use std::fmt;

use crate::netpackat::ast::{Expr, FieldLiteral, FieldType, PacketType, Policy};

/// Prints a parsed NetPacKAT AST as source, preserving its policy structure.
pub fn pretty_print(expr: &Expr) -> String {
    Source(expr).to_string()
}

struct Source<'a>(&'a Expr);

impl fmt::Display for Source<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut expr = self.0;

        loop {
            match expr {
                Expr::Var(name) => return writeln!(out, "{name}"),
                Expr::Packet { name, fields, body } => {
                    writeln!(out, "packet {name} {{")?;
                    for field in fields {
                        let name = &field.name;
                        match &field.ty {
                            FieldType::Bits(width) => writeln!(out, "  {name}: bits[{width}]")?,
                            FieldType::Ipv4Addr => writeln!(out, "  {name}: ip4_addr")?,
                        }
                    }
                    writeln!(out, "}} in")?;
                    expr = body;
                }
                Expr::Let {
                    name,
                    packet_type,
                    policy,
                    body,
                } => {
                    write!(out, "let {name} : ")?;
                    write_packet_type(out, packet_type)?;
                    write!(out, " = ")?;
                    write_policy(out, policy, 0)?;
                    writeln!(out, " in")?;
                    expr = body;
                }
            }
        }
    }
}

fn write_packet_type(out: &mut fmt::Formatter<'_>, packet_type: &PacketType) -> fmt::Result {
    match packet_type {
        PacketType::Name(name) => write!(out, "{name}"),
        PacketType::App(name, inner) => {
            write!(out, "{name}<")?;
            write_packet_type(out, inner)?;
            write!(out, ">")
        }
    }
}

fn write_literal(out: &mut fmt::Formatter<'_>, literal: &FieldLiteral) -> fmt::Result {
    match literal {
        FieldLiteral::Decimal(value) | FieldLiteral::Ipv4(value) => write!(out, "{value}"),
        FieldLiteral::Binary(digits) => write!(out, "0b{digits}"),
        FieldLiteral::Hex(digits) => write!(out, "0x{digits}"),
    }
}

fn write_policy(out: &mut fmt::Formatter<'_>, policy: &Policy, min_precedence: u8) -> fmt::Result {
    let precedence = match policy {
        Policy::Union(..) => 1,
        Policy::Seq(..) => 2,
        Policy::Neg(..) => 3,
        Policy::Star(..) | Policy::As(..) => 4,
        _ => 5,
    };
    let needs_parens = precedence < min_precedence;
    if needs_parens {
        write!(out, "(")?;
    }

    match policy {
        Policy::Drop => write!(out, "0")?,
        Policy::Id => write!(out, "1")?,
        Policy::Dup => write!(out, "dup")?,
        Policy::Var(name) => write!(out, "{name}")?,
        Policy::Test(field, value) => {
            write!(out, "{field} = ")?;
            write_literal(out, value)?;
        }
        Policy::Assign(field, value) => {
            write!(out, "{field} := ")?;
            write_literal(out, value)?;
        }
        Policy::Union(left, right) | Policy::Seq(left, right) => {
            write_policy(out, left, precedence)?;
            let operator = if matches!(policy, Policy::Union(..)) {
                "+"
            } else {
                ";"
            };
            write!(out, " {operator} ")?;
            // Both binary operators parse left-associatively.
            write_policy(out, right, precedence + 1)?;
        }
        Policy::Neg(inner) => {
            write!(out, "!")?;
            write_policy(out, inner, precedence)?;
        }
        Policy::Star(inner) => {
            write_policy(out, inner, precedence)?;
            write!(out, "*")?;
        }
        Policy::As(inner, packet_type) => {
            write_policy(out, inner, precedence)?;
            write!(out, " as ")?;
            write_packet_type(out, packet_type)?;
        }
    }

    if needs_parens {
        write!(out, ")")?;
    }
    Ok(())
}
