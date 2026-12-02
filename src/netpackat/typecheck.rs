use std::collections::{HashMap, HashSet};

use super::ast::{Expr, FieldDecl, FieldLiteral, FieldType, PacketType, Policy};

#[derive(Debug)]
pub struct CheckedProgram<'ast> {
    pub entry_type: &'ast PacketType,
    pub ast: Expr,
}

pub fn typecheck_and_resolve(expr: &Expr) -> Result<CheckedProgram<'_>, TypeError> {
    TypeChecker::default().run(expr)
}

pub fn typecheck(expr: &Expr) -> Result<&PacketType, TypeError> {
    Ok(typecheck_and_resolve(expr)?.entry_type)
}

#[derive(Debug)]
pub struct TypeError {
    pub message: String,
}

#[derive(Default)]
struct Env<'ast> {
    sigma: HashMap<&'ast str, &'ast [FieldDecl]>,
    pi: HashMap<&'ast str, &'ast PacketType>,
    delta: HashMap<&'ast str, Policy>,
}

fn env_lookup<'map, T>(map: &'map HashMap<&str, T>, name: &str) -> Result<&'map T, TypeError> {
    map.get(name).ok_or_else(|| TypeError {
        message: format!("Unbound name '{name}'"),
    })
}

#[derive(Default)]
struct TypeChecker<'ast> {
    env: Env<'ast>,
}

impl<'ast> TypeChecker<'ast> {
    fn run(&mut self, expr: &'ast Expr) -> Result<CheckedProgram<'ast>, TypeError> {
        match expr {
            Expr::Var(name) => Ok(CheckedProgram {
                entry_type: *env_lookup(&self.env.pi, name)?,
                ast: Expr::Var(name.clone()),
            }),
            Expr::Packet { name, fields, body } => {
                if self.env.sigma.contains_key(name.as_str()) {
                    return Err(TypeError {
                        message: format!("Packet '{name}' is already declared"),
                    });
                }

                wf_fields(fields)?;
                self.env.sigma.insert(name.as_str(), fields);

                let CheckedProgram { entry_type, ast } = self.run(body)?;
                Ok(CheckedProgram {
                    entry_type,
                    ast: Expr::Packet {
                        name: name.clone(),
                        fields: fields.clone(),
                        body: Box::new(ast),
                    },
                })
            }
            Expr::Let {
                name,
                packet_type,
                policy,
                body,
            } => {
                wf_packet_type(&self.env.sigma, packet_type)?;
                self.check_policy(policy, packet_type)?;
                let resolved = resolve(&self.env.delta, policy)?;

                self.env.pi.insert(name.as_str(), packet_type);
                self.env.delta.insert(name.as_str(), resolved.clone());

                let CheckedProgram { entry_type, ast } = self.run(body)?;
                Ok(CheckedProgram {
                    entry_type,
                    ast: Expr::Let {
                        name: name.clone(),
                        packet_type: packet_type.clone(),
                        policy: resolved,
                        body: Box::new(ast),
                    },
                })
            }
        }
    }

    fn check_policy(&self, policy: &Policy, ambient: &PacketType) -> Result<(), TypeError> {
        match policy {
            Policy::Drop | Policy::Id | Policy::Dup => Ok(()),

            Policy::Test(field, literal) | Policy::Assign(field, literal) => {
                let width = lookup_field(&self.env.sigma, ambient, field)?.width();
                check_literal(field, literal, width).map(|_| ())
            }
            Policy::Var(name) => {
                let declared = *env_lookup(&self.env.pi, name)?;
                if declared != ambient {
                    return Err(TypeError {
                        message: format!(
                            "Policy '{name}' has type {declared:?}. Expected {ambient:?}"
                        ),
                    });
                }
                Ok(())
            }
            Policy::Neg(inner) => {
                self.check_policy(inner, ambient)?;
                test(&self.env.delta, inner)
            }
            Policy::Seq(left, right) | Policy::Union(left, right) => {
                self.check_policy(left, ambient)?;
                self.check_policy(right, ambient)
            }
            Policy::Star(inner) => self.check_policy(inner, ambient),
            Policy::As(inner, as_type) => {
                if !subtype(as_type, ambient) {
                    return Err(TypeError {
                        message: format!("Cannot use 'as {as_type:?}' at packet type {ambient:?}"),
                    });
                }

                let inner_ambient = match as_type {
                    PacketType::Name(_) => as_type,
                    PacketType::App(_, inner_type) => inner_type.as_ref(),
                };
                wf_packet_type(&self.env.sigma, inner_ambient)?;
                self.check_policy(inner, inner_ambient)
            }
        }
    }
}

// #########################################
// #                Helpers                #
// #########################################

fn wf_fields(fields: &[FieldDecl]) -> Result<(), TypeError> {
    if fields.is_empty() {
        return Err(TypeError {
            message: "Packet must declare at least one field".to_owned(),
        });
    }

    let names: HashSet<_> = fields.iter().map(|field| field.name.as_str()).collect();

    if names.len() != fields.len() {
        return Err(TypeError {
            message: "Duplicate field name in packet declaration".to_owned(),
        });
    }

    Ok(())
}

fn wf_packet_type(
    sigma: &HashMap<&str, &[FieldDecl]>,
    packet_type: &PacketType,
) -> Result<(), TypeError> {
    match packet_type {
        PacketType::Name(name) => env_lookup(sigma, name).map(|_| ()),
        PacketType::App(name, inner) => {
            let outer = PacketType::Name(name.clone());
            wf_packet_type(sigma, &outer)?;
            wf_packet_type(sigma, inner)?;

            let outer_fields = fields(sigma, &outer)?;
            let inner_fields = fields(sigma, inner)?;

            if let Some(field_name) = outer_fields.intersection(&inner_fields).min() {
                return Err(TypeError {
                    message: format!(
                        "Field '{field_name}' appears in both '{name}' and its inner packet type"
                    ),
                });
            }

            Ok(())
        }
    }
}

fn fields<'ast>(
    sigma: &HashMap<&'ast str, &'ast [FieldDecl]>,
    packet_type: &PacketType,
) -> Result<HashSet<&'ast str>, TypeError> {
    match packet_type {
        PacketType::Name(name) => {
            let record = *env_lookup(sigma, name)?;
            Ok(record.iter().map(|field| field.name.as_str()).collect())
        }
        PacketType::App(name, inner) => {
            let record = *env_lookup(sigma, name)?;
            let mut names = fields(sigma, inner)?;
            names.extend(record.iter().map(|field| field.name.as_str()));
            Ok(names)
        }
    }
}

fn lookup_field<'ast>(
    sigma: &HashMap<&str, &'ast [FieldDecl]>,
    packet_type: &PacketType,
    field: &str,
) -> Result<&'ast FieldType, TypeError> {
    let name = match packet_type {
        PacketType::Name(name) | PacketType::App(name, _) => name,
    };
    let record = *env_lookup(sigma, name)?;
    if let Some(decl) = record.iter().find(|decl| decl.name == field) {
        return Ok(&decl.ty);
    }

    match packet_type {
        PacketType::App(_, inner) => lookup_field(sigma, inner, field),
        PacketType::Name(_) => Err(TypeError {
            message: format!("Unknown field '{field}'"),
        }),
    }
}

fn parse_unsigned(digits: &str, radix: u32) -> Option<u128> {
    if digits.starts_with('+') {
        return None;
    }
    u128::from_str_radix(digits, radix).ok()
}

fn literal_value_and_width(literal: &FieldLiteral) -> Option<(u128, usize)> {
    Some(match literal {
        FieldLiteral::Decimal(digits) => {
            let value = parse_unsigned(digits, 10)?;
            let width = (u128::BITS - value.leading_zeros()).max(1);
            (value, width as usize)
        }
        FieldLiteral::Binary(digits) => (parse_unsigned(digits, 2)?, digits.len()),
        FieldLiteral::Hex(digits) => (parse_unsigned(digits, 16)?, digits.len().checked_mul(4)?),
        FieldLiteral::Ipv4(address) => (u128::from(ipv4_value(address)?), 32),
    })
}

fn check_literal(
    field: &str,
    literal: &FieldLiteral,
    field_width: u32,
) -> Result<(u128, usize), TypeError> {
    let (value, width) = literal_value_and_width(literal).ok_or_else(|| TypeError {
        message: format!("Invalid literal {literal:?} for field '{field}'"),
    })?;
    if width > field_width as usize {
        return Err(TypeError {
            message: format!(
                "Literal {literal:?} exceeds the {field_width}-bit width of field '{field}'"
            ),
        });
    }
    Ok((value, width))
}

pub(super) fn literal_bits(
    field: &str,
    literal: &FieldLiteral,
    field_width: u32,
) -> Result<Vec<bool>, TypeError> {
    let (value, width) = check_literal(field, literal, field_width)?;
    let value_width = (u128::BITS - value.leading_zeros()) as usize;
    let mut bits: Vec<bool> = (0..value_width)
        .map(|bit| (value >> bit) & 1 == 1)
        .collect();
    bits.resize(width, false);
    Ok(bits)
}

fn ipv4_value(address: &str) -> Option<u32> {
    let mut parts = address.split('.');
    let mut octets = [0; 4];
    for octet in &mut octets {
        let digits = parts.next()?;
        if !digits.bytes().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        *octet = digits.parse().ok()?;
    }
    parts.next().is_none().then(|| u32::from_be_bytes(octets))
}

fn resolve(delta: &HashMap<&str, Policy>, policy: &Policy) -> Result<Policy, TypeError> {
    use Policy::*;

    Ok(match policy {
        Var(name) => env_lookup(delta, name)?.clone(),
        atom @ (Drop | Id | Test(..) | Assign(..) | Dup) => atom.clone(),
        Neg(inner) => Neg(Box::new(resolve(delta, inner)?)),
        Seq(left, right) => Seq(
            Box::new(resolve(delta, left)?),
            Box::new(resolve(delta, right)?),
        ),
        Union(left, right) => Union(
            Box::new(resolve(delta, left)?),
            Box::new(resolve(delta, right)?),
        ),
        Star(inner) => Star(Box::new(resolve(delta, inner)?)),
        As(inner, packet_type) => As(Box::new(resolve(delta, inner)?), packet_type.clone()),
    })
}

fn test(delta: &HashMap<&str, Policy>, policy: &Policy) -> Result<(), TypeError> {
    use Policy::*;

    match policy {
        Drop | Id | Test(..) => Ok(()),
        Neg(inner) | As(inner, _) => test(delta, inner),
        Seq(left, right) | Union(left, right) => {
            test(delta, left)?;
            test(delta, right)
        }
        Var(name) => test(delta, env_lookup(delta, name)?),
        Assign(..) | Dup | Star(_) => Err(TypeError {
            message: "Negation requires a predicate".to_owned(),
        }),
    }
}

fn subtype(sub: &PacketType, sup: &PacketType) -> bool {
    use PacketType::{App, Name};

    match (sub, sup) {
        (Name(sub_name) | App(sub_name, _), Name(sup_name)) => sub_name == sup_name,
        (App(sub_name, sub_inner), App(sup_name, sup_inner)) => {
            sub_name == sup_name && subtype(sub_inner, sup_inner)
        }
        (Name(_), App(..)) => false,
    }
}

// ########################################
// #                 Test                 #
// ########################################

#[cfg(test)]
mod tests {
    use super::{PacketType, typecheck};
    use crate::netpackat::parse;

    const HEADER: &str = "packet Header { kind: bits[5] dst: ip4_addr } in";
    const STACK: &str = "
        packet Ethernet { eth_type: bits[16] } in
        packet IPv4 { ip_dst: ip4_addr } in
        packet TCP { dst_port: bits[16] } in
    ";

    fn assert_type(source: &str, expected: PacketType) {
        let expr = parse(source).expect("test program should parse");
        let actual = typecheck(&expr).unwrap_or_else(|error| panic!("{error:?}\n{source}"));
        assert_eq!(actual, &expected, "{source}");
    }

    fn assert_type_error(source: &str, expected: &str) {
        let expr = parse(source).expect("test program should parse");
        let error = typecheck(&expr).expect_err(source);
        assert!(error.message.contains(expected), "{error:?}\n{source}");
    }

    fn ethernet_ipv4() -> PacketType {
        PacketType::App("Ethernet".into(), Box::new(PacketType::Name("IPv4".into())))
    }

    #[test]
    fn checks_fields_of_nested_packet_types() {
        assert_type(
            &format!(
                "{STACK}
                 let main : Ethernet<IPv4> =
                     (eth_type = 0x0800; ip_dst := 10.0.0.1; dup)* + 0
                 in main"
            ),
            ethernet_ipv4(),
        );
        assert_type_error(
            &format!("{STACK} let main : Ethernet = ip_dst = 10.0.0.1 in main"),
            "Unknown field 'ip_dst'",
        );
    }

    #[test]
    fn rejects_invalid_packet_types_and_declarations() {
        for (source, expected) in [
            (
                "packet H { f: bits[1] } in packet H { g: bits[1] } in missing",
                "Packet 'H' is already declared",
            ),
            (
                "packet H { f: bits[1] f: bits[2] } in missing",
                "Duplicate field name",
            ),
            (
                "packet H { f: bits[1] } in let main : H<Missing> = 1 in main",
                "Unbound name 'Missing'",
            ),
            (
                "packet A { f: bits[1] } in packet B { f: bits[2] } in
                 let main : A<B> = 1 in main",
                "Field 'f' appears in both 'A' and its inner packet type",
            ),
        ] {
            assert_type_error(source, expected);
        }
    }

    #[test]
    fn rejects_unbound_policy_names() {
        assert_type_error("missing", "Unbound name 'missing'");
        assert_type_error(
            &format!("{HEADER} let main : Header = main in main"),
            "Unbound name 'main'",
        );
    }

    #[test]
    fn checks_literal_widths_in_tests_and_assignments() {
        for (fits, overflows) in [("31", "32"), ("0b11111", "0b100000"), ("0xf", "0x20")] {
            for operator in ["=", ":="] {
                assert_type(
                    &format!("{HEADER} let main : Header = kind {operator} {fits} in main"),
                    PacketType::Name("Header".into()),
                );
                assert_type_error(
                    &format!("{HEADER} let main : Header = kind {operator} {overflows} in main"),
                    "exceeds the 5-bit width of field 'kind'",
                );
            }
        }
    }

    #[test]
    fn checks_ipv4_octets_and_field_width() {
        assert_type(
            &format!("{HEADER} let main : Header = dst = 255.255.255.255 in main"),
            PacketType::Name("Header".into()),
        );
        assert_type_error(
            &format!("{HEADER} let main : Header = dst = 256.0.0.1 in main"),
            "Invalid literal",
        );
        assert_type_error(
            &format!("{HEADER} let main : Header = dst := 4294967296 in main"),
            "exceeds the 32-bit width of field 'dst'",
        );
    }

    #[test]
    fn agrees_with_katch2_on_supported_alias_literals() {
        use crate::{desugar::desugar, parser::parse_expressions};

        for (width, literal, expected) in [
            (5, "31", true),
            (5, "0b11111", true),
            (5, "0b00011111", false),
            (5, "0x001f", false),
            (5, "0.0.0.31", false),
            (32, "0.0.0.31", true),
            (129, "1", true),
            (129, "340282366920938463463374607431768211456", false),
        ] {
            for (typed_op, katch_op) in [("=", "~"), (":=", ":=")] {
                let typed = format!(
                    "packet H {{ f: bits[{width}] }} in let p : H = f {typed_op} {literal} in p"
                );
                let katch = format!("let f = &x[0..{width}] in f {katch_op} {literal}");
                let ast = parse(&typed).unwrap();
                let katch_accepted =
                    parse_expressions(&katch).is_ok_and(|exprs| desugar(&exprs[0]).is_ok());
                assert_eq!(katch_accepted, expected, "{katch}");
                assert_eq!(typecheck(&ast).is_ok(), katch_accepted, "{typed}");
            }
        }
    }

    #[test]
    fn katch2_desugars_the_generated_ast_at_the_u128_boundary() {
        use super::{FieldLiteral, literal_bits};
        use crate::{
            desugar::desugar,
            expr::{Expr as KatchExpr, Pattern},
        };

        let value = FieldLiteral::Decimal(u128::MAX.to_string());
        let bits = literal_bits("f", &value, 129).unwrap();
        assert_eq!(bits, vec![true; 128]);
        assert!(literal_bits("f", &value, 127).is_err());

        let full_width_bits = [bits.clone(), vec![false]].concat();
        let comparisons = [
            (
                KatchExpr::var_assign("f".into(), bits.clone()),
                KatchExpr::bit_range_assign(0, 129, full_width_bits.clone()),
            ),
            (
                KatchExpr::var_match("f".into(), Pattern::Exact(bits)),
                KatchExpr::bit_range_test(0, 129, full_width_bits),
            ),
        ];
        for (aliased, expected) in comparisons {
            let expr = KatchExpr::let_bit_range("f".into(), 0, 129, aliased);
            assert_eq!(desugar(&expr).unwrap(), desugar(&expected).unwrap());
        }
    }

    #[test]
    fn resolves_policy_references_before_shadowing() {
        let bindings = format!(
            "{HEADER}
             let p : Header = kind = 1 in
             let saved : Header = 0 + (p; 1) in
             let p : Header = p; kind := 2 in"
        );
        assert_type(
            &format!("{bindings} let main : Header = !(saved as Header) in main"),
            PacketType::Name("Header".into()),
        );
        assert_type_error(
            &format!("{bindings} let main : Header = !p in main"),
            "Negation requires a predicate",
        );
    }

    #[test]
    fn rejects_negation_of_non_predicates() {
        for policy in ["kind := 1", "dup", "1*", "0 + (kind = 1; dup)"] {
            assert_type_error(
                &format!("{HEADER} let main : Header = !({policy}) in main"),
                "Negation requires a predicate",
            );
        }
    }

    #[test]
    fn requires_explicit_as_for_an_inner_policy() {
        let bindings = format!(
            "{STACK}
             let ipv4 : Ethernet = eth_type = 0x0800 in
             let arp : Ethernet = eth_type = 0x0806 in
             let allow_host : IPv4 = ip_dst = 10.0.0.1 in"
        );
        assert_type(
            &format!(
                "{bindings}
                 let main : Ethernet = arp + (ipv4; allow_host as Ethernet<IPv4>) in main"
            ),
            PacketType::Name("Ethernet".into()),
        );
        assert_type_error(
            &format!("{bindings} let main : Ethernet = (arp + ipv4); allow_host in main"),
            "Policy 'allow_host' has type",
        );
    }

    #[test]
    fn checks_nested_as_targets_and_requires_exact_policy_types() {
        let bindings = format!(
            "{STACK}
             let inner : IPv4<TCP> = dst_port = 443 in
             let outer : Ethernet<IPv4<TCP>> = 1 in"
        );
        assert_type(
            &format!(
                "{bindings}
                 let main : Ethernet<IPv4> = !(inner as Ethernet<IPv4<TCP>>) in main"
            ),
            ethernet_ipv4(),
        );
        assert_type_error(
            &format!("{bindings} let main : Ethernet<IPv4> = 1 as Ethernet<TCP> in main"),
            "Cannot use 'as",
        );
        assert_type_error(
            &format!("{bindings} let main : Ethernet = 1 as Ethernet<Missing> in main"),
            "Unbound name 'Missing'",
        );
        assert_type_error(
            &format!("{bindings} let main : Ethernet<IPv4> = outer in main"),
            "Policy 'outer' has type",
        );
    }
}
