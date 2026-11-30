use std::collections::{HashMap, HashSet};

use super::ast::{Expr, FieldDecl, FieldLiteral, FieldType, PacketType, Policy};

pub fn typecheck(expr: &Expr) -> Result<&PacketType, TypeError> {
    let mut checker = TypeChecker::default();
    checker.check_expr(expr)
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
    fn check_expr(&mut self, expr: &'ast Expr) -> Result<&'ast PacketType, TypeError> {
        match expr {
            Expr::Var(name) => env_lookup(&self.env.pi, name).copied(),
            Expr::Packet { name, fields, body } => {
                if self.env.sigma.contains_key(name.as_str()) {
                    return Err(TypeError {
                        message: format!("Packet '{name}' is already declared"),
                    });
                }

                wf_fields(fields)?;
                self.env.sigma.insert(name.as_str(), fields);
                self.check_expr(body)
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
                self.env.delta.insert(name.as_str(), resolved);
                self.check_expr(body)
            }
        }
    }

    fn check_policy(&self, policy: &Policy, ambient: &PacketType) -> Result<(), TypeError> {
        match policy {
            Policy::Drop | Policy::Id | Policy::Dup => Ok(()),

            Policy::Test(field, literal) | Policy::Assign(field, literal) => {
                let field_type = lookup_field(&self.env.sigma, ambient, field)?;
                let width = match field_type {
                    FieldType::Bits(width) => width.get(),
                    FieldType::Ipv4Addr => 32,
                };
                match literal_fits(literal, width) {
                    Some(true) => Ok(()),
                    Some(false) => Err(TypeError {
                        message: format!(
                            "Literal {literal:?} exceeds the {width}-bit width of field '{field}'"
                        ),
                    }),
                    None => Err(TypeError {
                        message: format!("Invalid literal {literal:?} for field '{field}'"),
                    }),
                }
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

// None indicates a malformed literal.
fn literal_fits(literal: &FieldLiteral, width: u32) -> Option<bool> {
    let (digits, radix) = match literal {
        FieldLiteral::Decimal(digits) => (digits, 10),
        FieldLiteral::Binary(digits) => (digits, 2),
        FieldLiteral::Hex(digits) => (digits, 16),
        FieldLiteral::Ipv4(address) => {
            let value = ipv4_value(address)?;
            return Some(u32::BITS - value.leading_zeros() <= width);
        }
    };
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }

    let digits = digits.trim_start_matches('0');
    let Some(first) = digits.chars().next() else {
        return Some(true);
    };
    if radix == 10 {
        return Some(decimal_fits(digits, width));
    }

    // Each digit after the first contributes one bit in binary or four in hex.
    let first_width = u32::BITS - first.to_digit(radix)?.leading_zeros();
    let bits_per_digit = radix.trailing_zeros();
    Some(
        first_width <= width
            && digits.len() - 1 <= ((width - first_width) / bits_per_digit) as usize,
    )
}

fn decimal_fits(digits: &str, width: u32) -> bool {
    if digits.len() <= (width / 4) as usize {
        return true;
    }

    // Accumulate the value in little-endian 32-bit words, stopping at overflow.
    let mut words = vec![0u32];
    for digit in digits.bytes() {
        let mut carry = u64::from(digit - b'0');
        for word in &mut words {
            carry += u64::from(*word) * 10;
            *word = carry as u32;
            carry >>= u32::BITS;
        }
        if carry != 0 {
            words.push(carry as u32);
        }

        let high_word = words[words.len() - 1];
        let bits = (words.len() - 1) as u64 * u64::from(u32::BITS)
            + u64::from(u32::BITS - high_word.leading_zeros());
        if bits > u64::from(width) {
            return false;
        }
    }
    true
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
        for (fits, overflows) in [
            ("31", "32"),
            ("0b00011111", "0b100000"),
            ("0x001f", "0x20"),
            ("0.0.0.31", "0.0.0.32"),
        ] {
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
    fn checks_decimal_literals_wider_than_u128() {
        const TWO_TO_128: &str = "340282366920938463463374607431768211456";

        assert_type(
            &format!(
                "packet Wide {{ f: bits[129] }} in let main : Wide = f = {TWO_TO_128} in main"
            ),
            PacketType::Name("Wide".into()),
        );
        assert_type_error(
            &format!(
                "packet Wide {{ f: bits[128] }} in let main : Wide = f = {TWO_TO_128} in main"
            ),
            "exceeds the 128-bit width of field 'f'",
        );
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
