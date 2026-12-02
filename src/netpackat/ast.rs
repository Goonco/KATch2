use std::num::NonZeroU32;

pub type Id = String;

#[derive(Debug)]
pub enum Expr {
    Var(Id),
    Packet {
        name: Id,
        fields: Vec<FieldDecl>,
        body: Box<Expr>,
    },
    Let {
        name: Id,
        packet_type: PacketType,
        policy: Policy,
        body: Box<Expr>,
    },
}

#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: Id,
    pub ty: FieldType,
}

#[derive(Debug, Clone)]
pub enum FieldType {
    Bits(NonZeroU32),
    Ipv4Addr,
}

impl FieldType {
    pub fn width(&self) -> u32 {
        match self {
            Self::Bits(bits) => bits.get(),
            Self::Ipv4Addr => 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PacketType {
    Name(Id),
    App(Id, Box<PacketType>),
}

#[derive(Debug, Clone)]
pub enum FieldLiteral {
    Decimal(String),
    Binary(String),
    Hex(String),
    Ipv4(String),
}

#[derive(Debug, Clone)]
pub enum Policy<V = Id> {
    Drop,
    Id,
    Var(V),
    Test(Id, FieldLiteral),
    Assign(Id, FieldLiteral),
    Dup,
    Neg(Box<Policy<V>>),
    Seq(Box<Policy<V>>, Box<Policy<V>>),
    Union(Box<Policy<V>>, Box<Policy<V>>),
    Star(Box<Policy<V>>),
    As(Box<Policy<V>>, PacketType),
}

pub type ResolvedPolicy = Policy<std::convert::Infallible>;
