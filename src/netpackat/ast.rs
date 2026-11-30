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

#[derive(Debug)]
pub struct FieldDecl {
    pub name: Id,
    pub ty: FieldType,
}

#[derive(Debug)]
pub enum FieldType {
    Bits(NonZeroU32),
    Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
pub enum Policy {
    Drop,
    Id,
    Var(Id),
    Test(Id, FieldLiteral),
    Assign(Id, FieldLiteral),
    Dup,
    Neg(Box<Policy>),
    Seq(Box<Policy>, Box<Policy>),
    Union(Box<Policy>, Box<Policy>),
    Star(Box<Policy>),
    As(Box<Policy>, PacketType),
}
