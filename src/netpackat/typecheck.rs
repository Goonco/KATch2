use std::collections::{HashMap, HashSet};

use crate::netpackat::ast::ResolvedPolicy;

use super::ast::{Expr, FieldDecl, FieldLiteral, FieldType, PacketType, Policy, ResolvedExpr};

pub fn typecheck(expr: &Expr) -> Result<ResolvedExpr, TypeError> {
    TypeChecker::default().run(expr)
}

#[derive(Debug)]
pub struct TypeError {
    pub message: String,
}

#[derive(Default)]
struct Env<'ast> {
    sigma: HashMap<&'ast str, &'ast [FieldDecl]>,
    pi: HashMap<&'ast str, &'ast PacketType>,
    delta: HashMap<&'ast str, ResolvedPolicy>,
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
    fn run(&mut self, expr: &'ast Expr) -> Result<ResolvedExpr, TypeError> {
        self.step_expr(expr)
    }

    fn step_expr(&mut self, expr: &'ast Expr) -> Result<ResolvedExpr, TypeError> {
        match expr {
            Expr::Var(name) => Ok(ResolvedExpr::Var(name.clone())),

            Expr::Packet { name, fields, body } => {
                if self.env.sigma.contains_key(name.as_str()) {
                    return Err(TypeError {
                        message: format!("Packet '{name}' is already declared"),
                    });
                }

                wf_fields(fields)?;
                self.env.sigma.insert(name.as_str(), fields);

                Ok(ResolvedExpr::Packet {
                    name: name.clone(),
                    fields: fields.clone(),
                    body: Box::new(self.step_expr(body)?),
                })
            }
            Expr::Let {
                name,
                packet_type,
                policy,
                body,
            } => {
                wf_packet_type(&self.env.sigma, packet_type)?;
                let resolved = self.step_policy(policy, packet_type)?;

                self.env.pi.insert(name.as_str(), packet_type);
                self.env.delta.insert(name.as_str(), resolved.clone());

                Ok(ResolvedExpr::Let {
                    name: name.clone(),
                    packet_type: packet_type.clone(),
                    policy: resolved,
                    body: Box::new(self.step_expr(body)?),
                })
            }
        }
    }

    fn step_policy(
        &self,
        policy: &Policy,
        ambient: &PacketType,
    ) -> Result<ResolvedPolicy, TypeError> {
        match policy {
            Policy::Drop => Ok(ResolvedPolicy::Drop),
            Policy::Id => Ok(ResolvedPolicy::Id),
            Policy::Dup => Ok(ResolvedPolicy::Dup),

            Policy::Test(field, literal) => {
                let width = lookup_field(&self.env.sigma, ambient, field)?.width();
                check_literal(field, literal, width)?;
                Ok(ResolvedPolicy::Test(field.clone(), literal.clone()))
            }
            Policy::Assign(field, literal) => {
                let width = lookup_field(&self.env.sigma, ambient, field)?.width();
                check_literal(field, literal, width)?;
                Ok(ResolvedPolicy::Assign(field.clone(), literal.clone()))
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
                Ok(env_lookup(&self.env.delta, name)?.clone())
            }
            Policy::Neg(inner) => {
                let inner = self.step_policy(inner, ambient)?;
                test(&inner)?;
                Ok(Policy::Neg(Box::new(inner)))
            }
            Policy::Seq(left, right) => {
                let left = self.step_policy(left, ambient)?;
                let right = self.step_policy(right, ambient)?;
                Ok(Policy::Seq(Box::new(left), Box::new(right)))
            }
            Policy::Union(left, right) => {
                let left = self.step_policy(left, ambient)?;
                let right = self.step_policy(right, ambient)?;
                Ok(Policy::Union(Box::new(left), Box::new(right)))
            }
            Policy::Star(inner) => {
                let inner = self.step_policy(inner, ambient)?;
                Ok(Policy::Star(Box::new(inner)))
            }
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
                let resolved = self.step_policy(inner, inner_ambient)?;
                Ok(ResolvedPolicy::As(Box::new(resolved), as_type.clone()))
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

fn test(policy: &ResolvedPolicy) -> Result<(), TypeError> {
    use Policy::*;

    match policy {
        Drop | Id | Test(..) => Ok(()),
        Neg(inner) | As(inner, _) => test(inner),
        Seq(left, right) | Union(left, right) => {
            test(left)?;
            test(right)
        }
        Var(never) => match *never {},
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
