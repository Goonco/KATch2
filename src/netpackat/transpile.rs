use std::collections::HashMap;
use std::ops::Range;

use crate::expr::{Exp, Expr as KatchExpr, Pattern};

use super::ast::{Expr, FieldDecl, FieldLiteral, PacketType, Policy};
use super::typecheck::{TypeError, literal_bits, typecheck_and_resolve};

#[derive(Debug)]
pub struct TranspiledProgram {
    pub expr: Exp,
    pub packet_width: u32,
}

#[derive(Debug)]
pub enum TranspileError {
    Type(TypeError),
    PacketWidthOverflow,
}

pub fn transpile(ast: &Expr) -> Result<TranspiledProgram, TranspileError> {
    let checked = typecheck_and_resolve(ast).map_err(TranspileError::Type)?;
    let mut transpiler = Transpiler::default();
    transpiler.run(&checked.ast, checked.entry_type)
}

#[derive(Default)]
struct Env<'ast> {
    packet_layouts: HashMap<PacketType, HashMap<&'ast str, Range<u32>>>,

    declared_aliases: HashMap<String, Range<u32>>,
    needed_aliases: HashMap<String, Range<u32>>,
}

#[derive(Default)]
struct Transpiler<'ast> {
    env: Env<'ast>,
}

impl<'ast> Transpiler<'ast> {
    fn run(
        &mut self,
        ast: &'ast Expr,
        entry_type: &PacketType,
    ) -> Result<TranspiledProgram, TranspileError> {
        self.layout_expr(ast)?;
        let expr = self.lower_expr(ast)?;
        Ok(TranspiledProgram {
            packet_width: self.packet_width(entry_type).max(expr.num_fields()),
            expr,
        })
    }

    fn lower_expr(&mut self, expr: &'ast Expr) -> Result<Exp, TranspileError> {
        match expr {
            Expr::Var(name) => Ok(KatchExpr::var(name.clone())),
            Expr::Packet { body, .. } => self.lower_expr(body),
            Expr::Let {
                name,
                packet_type,
                policy,
                body,
            } => {
                let definition = self.lower_policy(policy, packet_type, 0)?;
                let mut aliases: Vec<_> = std::mem::take(&mut self.env.needed_aliases)
                    .into_iter()
                    .filter(|(alias, range)| self.env.declared_aliases.get(alias) != Some(range))
                    .collect();
                aliases.sort_unstable_by(|(left_name, left_range), (right_name, right_range)| {
                    left_range
                        .start
                        .cmp(&right_range.start)
                        .then_with(|| left_name.cmp(right_name))
                });

                self.env.declared_aliases.extend(aliases.iter().cloned());

                let body = self.lower_expr(body)?;
                let mut binding = KatchExpr::let_in(name.clone(), definition, body);

                for (alias, range) in aliases.into_iter().rev() {
                    binding = KatchExpr::let_bit_range(alias, range.start, range.end, binding);
                }

                Ok(binding)
            }
        }
    }

    fn lower_policy(
        &mut self,
        policy: &'ast Policy,
        packet_type: &PacketType,
        packet_offset: u32,
    ) -> Result<Exp, TranspileError> {
        Ok(match policy {
            Policy::Drop => KatchExpr::zero(),
            Policy::Id => KatchExpr::one(),
            Policy::Dup => KatchExpr::dup(),

            Policy::Neg(inner) => {
                KatchExpr::test_negation(self.lower_policy(inner, packet_type, packet_offset)?)
            }
            Policy::Star(inner) => {
                KatchExpr::star(self.lower_policy(inner, packet_type, packet_offset)?)
            }
            Policy::Seq(left, right) => KatchExpr::sequence(
                self.lower_policy(left, packet_type, packet_offset)?,
                self.lower_policy(right, packet_type, packet_offset)?,
            ),
            Policy::Union(left, right) => KatchExpr::union(
                self.lower_policy(left, packet_type, packet_offset)?,
                self.lower_policy(right, packet_type, packet_offset)?,
            ),

            Policy::Var(name) => {
                return Err(TranspileError::Type(TypeError {
                    message: format!("Unresolved policy reference '{name}'"),
                }));
            }

            Policy::Test(field, literal) => {
                let (alias, bits) = self.lower_field(field, literal, packet_type, packet_offset)?;
                KatchExpr::var_match(alias, Pattern::Exact(bits))
            }
            Policy::Assign(field, literal) => {
                let (alias, bits) = self.lower_field(field, literal, packet_type, packet_offset)?;
                KatchExpr::var_assign(alias, bits)
            }

            Policy::As(inner, target) => match target {
                PacketType::Name(_) => self.lower_policy(inner, target, packet_offset)?,
                PacketType::App(outer_name, inner_type) => {
                    let outer = PacketType::Name(outer_name.clone());
                    let inner_offset = add_offset(packet_offset, self.packet_width(&outer))?;
                    self.lower_policy(inner, inner_type, inner_offset)?
                }
            },
        })
    }

    fn lower_field(
        &mut self,
        field: &str,
        literal: &FieldLiteral,
        packet_type: &PacketType,
        packet_offset: u32,
    ) -> Result<(String, Vec<bool>), TranspileError> {
        let range = &self.env.packet_layouts[packet_type][field];
        let bits =
            literal_bits(field, literal, range.end - range.start).map_err(TranspileError::Type)?;
        let shifted =
            add_offset(packet_offset, range.start)?..add_offset(packet_offset, range.end)?;

        let mut alias = format!("{field}_at_{packet_offset}");
        let previous_range = self
            .env
            .needed_aliases
            .get(&alias)
            .or_else(|| self.env.declared_aliases.get(&alias));
        if previous_range.is_some_and(|previous| *previous != shifted) {
            // Alternative inner packet types can use the same name at different ranges.
            alias = format!("{alias}_{}_{}", shifted.start, shifted.end);
        }
        self.env.needed_aliases.insert(alias.clone(), shifted);
        Ok((alias, bits))
    }

    fn layout_expr(&mut self, expr: &'ast Expr) -> Result<(), TranspileError> {
        match expr {
            Expr::Var(_) => Ok(()),
            Expr::Packet {
                name, fields, body, ..
            } => {
                self.add_layout(&PacketType::Name(name.clone()), Some(fields))?;
                self.layout_expr(body)
            }
            Expr::Let {
                packet_type,
                policy,
                body,
                ..
            } => {
                self.add_layout(packet_type, None)?;
                self.layout_policy(policy)?;
                self.layout_expr(body)
            }
        }
    }

    fn layout_policy(&mut self, policy: &Policy) -> Result<(), TranspileError> {
        match policy {
            Policy::As(inner, packet_type) => {
                self.add_layout(packet_type, None)?;
                self.layout_policy(inner)
            }
            Policy::Neg(inner) | Policy::Star(inner) => self.layout_policy(inner),
            Policy::Seq(left, right) | Policy::Union(left, right) => {
                self.layout_policy(left)?;
                self.layout_policy(right)
            }
            Policy::Drop
            | Policy::Id
            | Policy::Var(_)
            | Policy::Test(..)
            | Policy::Assign(..)
            | Policy::Dup => Ok(()),
        }
    }

    fn add_layout(
        &mut self,
        packet_type: &PacketType,
        fields: Option<&'ast [FieldDecl]>,
    ) -> Result<(), TranspileError> {
        if self.env.packet_layouts.contains_key(packet_type) {
            return Ok(());
        }

        let ranges = match (packet_type, fields) {
            (PacketType::Name(_), Some(fields)) => {
                let mut end = 0u32;
                let mut ranges = HashMap::with_capacity(fields.len());

                for field in fields {
                    let start = end;
                    end = add_offset(start, field.ty.width())?;
                    ranges.insert(field.name.as_str(), start..end);
                }

                ranges
            }
            (PacketType::Name(_), None) => return Ok(()),
            (PacketType::App(outer_name, inner_type), _) => {
                self.add_layout(inner_type, None)?;

                let outer_type = PacketType::Name(outer_name.clone());
                let outer = &self.env.packet_layouts[&outer_type];
                let inner = &self.env.packet_layouts[inner_type.as_ref()];
                let offset = self.packet_width(&outer_type);

                let mut ranges = outer.clone();
                for (&name, range) in inner {
                    let shifted = add_offset(offset, range.start)?..add_offset(offset, range.end)?;
                    ranges.entry(name).or_insert(shifted);
                }

                ranges
            }
        };

        self.env.packet_layouts.insert(packet_type.clone(), ranges);
        Ok(())
    }

    fn packet_width(&self, packet_type: &PacketType) -> u32 {
        self.env.packet_layouts[packet_type]
            .values()
            .map(|range| range.end)
            .max()
            .unwrap_or(0)
    }
}

fn add_offset(offset: u32, width: u32) -> Result<u32, TranspileError> {
    offset
        .checked_add(width)
        .ok_or(TranspileError::PacketWidthOverflow)
}

#[cfg(test)]
mod tests {
    use super::{TranspileError, transpile};
    use crate::{desugar::desugar, netpackat::parse, parser::parse_expressions};

    fn assert_transpiles_to(source: &str, reference: &str, packet_width: u32) {
        let program = transpile(&parse(source).unwrap()).unwrap();
        assert_eq!(program.packet_width, packet_width);

        let expected = parse_expressions(reference).unwrap();
        assert_eq!(
            desugar(&program.expr).unwrap(),
            desugar(&expected[0]).unwrap()
        );
    }

    #[test]
    fn compares_intro_fixture_after_desugaring() {
        assert_transpiles_to(
            include_str!("../../examples/netpackat/intro.netpackat"),
            include_str!("../../examples/netpackat/intro.k2"),
            48,
        );
    }

    #[test]
    fn accumulates_nested_offsets_and_keeps_same_named_fields_distinct() {
        assert_transpiles_to(
            "packet Outer { tag: bits[3] } in
             packet Middle { kind: bits[2] } in
             packet Left { value: bits[1] } in
             packet Right { value: bits[2] } in
             let inner : Middle =
                 (value = 0 as Middle<Left>) + (value := 1 as Middle<Right>) in
             let main : Outer = inner as Outer<Middle> in main",
            "(x5 == 0) + (x5 := 1; x6 := 0)",
            7,
        );
    }

    #[test]
    fn rejects_packet_width_overflow() {
        let program = parse(
            "packet Outer { wide: bits[4294967295] } in
             packet Inner { bit: bits[1] } in
             let main : Outer<Inner> = 1 in main",
        )
        .unwrap();

        assert!(matches!(
            transpile(&program),
            Err(TranspileError::PacketWidthOverflow),
        ));
    }
}
