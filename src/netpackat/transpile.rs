use std::collections::HashMap;
use std::ops::Range;
use std::todo;

use crate::expr::Exp;

use super::ast::{Expr, FieldDecl, PacketType, Policy};
use super::typecheck::{TypeError, literal_bits, typecheck};
use crate::expr::{Expr as KatchExpr, Pattern};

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
    typecheck(ast).map_err(TranspileError::Type)?;

    let mut transpiler = Transpiler::default();
    transpiler.run(ast)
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
    fn run(&mut self, ast: &'ast Expr) -> Result<TranspiledProgram, TranspileError> {
        self.layout_expr(ast);
        let expr = self.lower_expr(ast)?;
        todo!()

        // let entry_width = self.env.packet_layouts[entry_type]
        //     .values()
        //     .map(|range| range.end)
        //     .max()
        //     .unwrap_or(0);

        // Ok(TranspiledProgram {
        //     packet_width: entry_width.max(expr.num_fields()),
        //     expr,
        // })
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
                let definition = self.lower_policy(policy, packet_type)?;
                let mut aliases: Vec<_> = std::mem::take(&mut self.env.needed_aliases)
                    .into_iter()
                    .filter(|(alias, range)| self.env.declared_aliases.get(alias) != Some(range))
                    .collect();
                aliases.sort_unstable_by_key(|(_, range)| range.start);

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
    ) -> Result<Exp, TranspileError> {
        Ok(match policy {
            Policy::Drop => KatchExpr::zero(),
            Policy::Id => KatchExpr::one(),
            Policy::Dup => KatchExpr::dup(),

            Policy::Neg(inner) => KatchExpr::test_negation(self.lower_policy(inner, packet_type)?),
            Policy::Star(inner) => KatchExpr::star(self.lower_policy(inner, packet_type)?),
            Policy::Seq(left, right) => KatchExpr::sequence(
                self.lower_policy(left, packet_type)?,
                self.lower_policy(right, packet_type)?,
            ),
            Policy::Union(left, right) => KatchExpr::union(
                self.lower_policy(left, packet_type)?,
                self.lower_policy(right, packet_type)?,
            ),

            Policy::Var(name) => {
                todo!("resolved policy still contains variable {name:?}")
            }

            Policy::Test(field, literal) | Policy::Assign(field, literal) => {
                let range = self.env.packet_layouts[packet_type][field.as_str()].clone();
                let bits = literal_bits(field, literal, range.end - range.start)
                    .map_err(TranspileError::Type)?;
                let alias = Self::field_alias(field, 0);
                self.env.needed_aliases.insert(alias.clone(), range);

                match policy {
                    Policy::Test(..) => KatchExpr::var_match(alias, Pattern::Exact(bits)),
                    Policy::Assign(..) => KatchExpr::var_assign(alias, bits),
                    _ => todo!(),
                }
            }

            Policy::As(inner, target) => match target {
                PacketType::Name(_) => self.lower_policy(inner, target)?,
                PacketType::App(..) => todo!("shit"),
            },
        })
    }

    fn layout_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Var(_) => {}
            Expr::Packet {
                name, fields, body, ..
            } => {
                self.add_layout(&PacketType::Name(name.clone()), Some(fields));
                self.layout_expr(body)
            }
            Expr::Let {
                packet_type,
                policy,
                body,
                ..
            } => {
                self.add_layout(packet_type, None);
                self.layout_policy(policy);
                self.layout_expr(body);
            }
        }
    }

    fn layout_policy(&mut self, policy: &'ast Policy) {
        match policy {
            Policy::As(inner, packet_type) => {
                self.add_layout(packet_type, None);
                self.layout_policy(inner);
            }
            Policy::Neg(inner) | Policy::Star(inner) => self.layout_policy(inner),
            Policy::Seq(left, right) | Policy::Union(left, right) => {
                self.layout_policy(left);
                self.layout_policy(right);
            }
            Policy::Drop
            | Policy::Id
            | Policy::Var(_)
            | Policy::Test(..)
            | Policy::Assign(..)
            | Policy::Dup => {}
        }
    }

    fn add_layout(&mut self, packet_type: &PacketType, fields: Option<&'ast [FieldDecl]>) {
        if self.env.packet_layouts.contains_key(packet_type) {
            return;
        }

        let ranges = match (packet_type, fields) {
            (PacketType::Name(_), Some(fields)) => {
                let mut end = 0u32;
                let mut ranges = HashMap::with_capacity(fields.len());

                for field in fields {
                    let start = end;
                    end += field.ty.width();
                    ranges.insert(field.name.as_str(), start..end);
                }

                ranges
            }
            (PacketType::Name(_), None) => return,
            (PacketType::App(outer_name, inner_type), _) => {
                self.add_layout(inner_type, None);

                let outer_type = PacketType::Name(outer_name.clone());
                let outer = &self.env.packet_layouts[&outer_type];
                let inner = &self.env.packet_layouts[inner_type.as_ref()];
                let offset = outer.values().map(|range| range.end).max().unwrap_or(0);

                let mut ranges = outer.clone();
                for (&name, range) in inner {
                    let shifted = (offset + range.start)..(offset + range.end);
                    ranges.entry(name).or_insert(shifted);
                }

                ranges
            }
        };

        self.env.packet_layouts.insert(packet_type.clone(), ranges);
    }

    fn field_alias(field: &str, packet_offset: u32) -> String {
        return format!("{field}_at_{packet_offset}");
    }
}
