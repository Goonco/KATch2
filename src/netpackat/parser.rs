use std::iter::Peekable;

use crate::parser::ParseError;

use std::num::NonZeroU32;

use super::ast::{Expr, FieldDecl, FieldLiteral, FieldType, Id, PacketType, Policy};
use super::lexer::{Lexer, Token, TokenKind};

pub fn parse(input: &str) -> Result<Expr, ParseError> {
    let mut parser = Parser::new(Lexer::new(input));
    let expr = parser.parse_expr()?;
    parser.expect(TokenKind::Eof, "end of input")?;
    Ok(expr)
}

pub struct Parser<'a> {
    lexer: Peekable<Lexer<'a>>,
}

impl<'a> Parser<'a> {
    fn new(lexer: Lexer<'a>) -> Self {
        Self {
            lexer: lexer.peekable(),
        }
    }

    fn consume_token(&mut self) -> Result<Token, ParseError> {
        self.lexer.next().expect("parser read past the EOF token")
    }

    fn expect(&mut self, kind: TokenKind, description: &str) -> Result<(), ParseError> {
        let token = self.consume_token()?;
        if token.kind == kind {
            return Ok(());
        }

        Err(ParseError::new(
            format!("Expected {description}"),
            token.span,
        ))
    }

    fn peek_kind(&mut self) -> Result<&TokenKind, ParseError> {
        match self.lexer.peek().expect("parser read past the EOF token") {
            Ok(token) => Ok(&token.kind),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        match self.peek_kind()? {
            TokenKind::Packet => self.parse_packet(),
            TokenKind::Let => self.parse_let(),
            TokenKind::Id(_) => Ok(Expr::Var(self.parse_id()?)),
            _ => {
                let token = self.consume_token()?;
                Err(ParseError::new(
                    "Expected an expression".to_owned(),
                    token.span,
                ))
            }
        }
    }

    fn parse_id(&mut self) -> Result<Id, ParseError> {
        let token = self.consume_token()?;
        match token.kind {
            TokenKind::Id(name) => Ok(name),
            _ => Err(ParseError::new("Expected a name".to_owned(), token.span)),
        }
    }

    fn parse_let(&mut self) -> Result<Expr, ParseError> {
        self.expect(TokenKind::Let, "'let'")?;
        let name = self.parse_id()?;
        self.expect(TokenKind::Colon, "':' after the policy name")?;
        let packet_type = self.parse_packet_type()?;
        self.expect(TokenKind::Eq, "'=' after the packet type")?;
        let policy = self.parse_policy()?;
        self.expect(TokenKind::In, "'in' after the policy")?;
        let body = Box::new(self.parse_expr()?);

        Ok(Expr::Let {
            name,
            packet_type,
            policy,
            body,
        })
    }

    fn parse_packet_type(&mut self) -> Result<PacketType, ParseError> {
        let name = self.parse_id()?;
        if self.peek_kind()? != &TokenKind::Lt {
            return Ok(PacketType::Name(name));
        }

        self.consume_token()?;
        let inner = self.parse_packet_type()?;
        self.expect(TokenKind::Gt, "'>' after the nested packet type")?;
        Ok(PacketType::App(name, Box::new(inner)))
    }

    fn parse_packet(&mut self) -> Result<Expr, ParseError> {
        self.expect(TokenKind::Packet, "'packet'")?;
        let name = self.parse_id()?;
        self.expect(TokenKind::LBrace, "'{' after the packet name")?;

        let mut fields = vec![self.parse_field_decl()?];
        while matches!(self.peek_kind()?, TokenKind::Id(_)) {
            fields.push(self.parse_field_decl()?);
        }

        self.expect(TokenKind::RBrace, "'}' after the packet fields")?;
        self.expect(TokenKind::In, "'in' after the packet declaration")?;
        let body = Box::new(self.parse_expr()?);

        Ok(Expr::Packet { name, fields, body })
    }

    fn parse_field_decl(&mut self) -> Result<FieldDecl, ParseError> {
        let name = self.parse_id()?;
        self.expect(TokenKind::Colon, "':' after the field name")?;
        let ty = self.parse_field_type()?;
        Ok(FieldDecl { name, ty })
    }

    fn parse_field_type(&mut self) -> Result<FieldType, ParseError> {
        let token = self.consume_token()?;
        match token.kind {
            TokenKind::Ip4Addr => Ok(FieldType::Ipv4Addr),
            TokenKind::Bits => {
                self.expect(TokenKind::LBracket, "'[' after 'bits'")?;
                let token = self.consume_token()?;
                let TokenKind::Number(digits) = token.kind else {
                    return Err(ParseError::new(
                        "Expected a decimal bit width".to_owned(),
                        token.span,
                    ));
                };
                let width = digits.parse::<NonZeroU32>().map_err(|_| {
                    ParseError::new(
                        format!("Bit width must be between 1 and {}", u32::MAX),
                        token.span,
                    )
                })?;
                self.expect(TokenKind::RBracket, "']' after the bit width")?;
                Ok(FieldType::Bits(width))
            }
            _ => Err(ParseError::new(
                "Expected 'bits' or 'ip4_addr'".to_owned(),
                token.span,
            )),
        }
    }

    fn parse_policy(&mut self) -> Result<Policy, ParseError> {
        let mut left = self.parse_sequence()?;
        while self.peek_kind()? == &TokenKind::Plus {
            self.consume_token()?;
            let right = self.parse_sequence()?;
            left = Policy::Union(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_sequence(&mut self) -> Result<Policy, ParseError> {
        let mut left = self.parse_prefix()?;
        while self.peek_kind()? == &TokenKind::Semicolon {
            self.consume_token()?;
            let right = self.parse_prefix()?;
            left = Policy::Seq(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_prefix(&mut self) -> Result<Policy, ParseError> {
        if self.peek_kind()? == &TokenKind::Not {
            self.consume_token()?;
            return Ok(Policy::Neg(Box::new(self.parse_prefix()?)));
        }

        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Policy, ParseError> {
        let mut policy = self.parse_atom()?;
        loop {
            match self.peek_kind()? {
                TokenKind::Star => {
                    self.consume_token()?;
                    policy = Policy::Star(Box::new(policy));
                }
                TokenKind::As => {
                    self.consume_token()?;
                    let packet_type = self.parse_packet_type()?;
                    policy = Policy::As(Box::new(policy), packet_type);
                }
                _ => return Ok(policy),
            }
        }
    }

    fn parse_atom(&mut self) -> Result<Policy, ParseError> {
        let token = self.consume_token()?;
        match token.kind {
            TokenKind::Number(value) if value == "0" => Ok(Policy::Drop),
            TokenKind::Number(value) if value == "1" => Ok(Policy::Id),
            TokenKind::Dup => Ok(Policy::Dup),
            TokenKind::LParen => {
                let policy = self.parse_policy()?;
                self.expect(TokenKind::RParen, "')' after the policy")?;
                Ok(policy)
            }
            TokenKind::Id(name) => match self.peek_kind()? {
                TokenKind::Eq => {
                    self.consume_token()?;
                    Ok(Policy::Test(name, self.parse_field_literal()?))
                }
                TokenKind::Assign => {
                    self.consume_token()?;
                    Ok(Policy::Assign(name, self.parse_field_literal()?))
                }
                _ => Ok(Policy::Var(name)),
            },
            _ => Err(ParseError::new("Expected a policy".to_owned(), token.span)),
        }
    }

    fn parse_field_literal(&mut self) -> Result<FieldLiteral, ParseError> {
        let token = self.consume_token()?;
        match token.kind {
            TokenKind::Number(value) => Ok(FieldLiteral::Decimal(value)),
            TokenKind::BinaryLiteral(value) => Ok(FieldLiteral::Binary(value)),
            TokenKind::HexLiteral(value) => Ok(FieldLiteral::Hex(value)),
            TokenKind::IpLiteral(value) => Ok(FieldLiteral::Ipv4(value)),
            _ => Err(ParseError::new(
                "Expected a field literal".to_owned(),
                token.span,
            )),
        }
    }
}

// #########################################
// #              Parser Test              #
// #########################################

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_policy(input: &str) -> Policy {
        let source = format!("let main : Header = {input} in main");
        match parse(&source).unwrap() {
            Expr::Let { policy, .. } => policy,
            other => panic!("expected a let expression, got {other:?}"),
        }
    }

    #[test]
    fn parses_packet_declaration_and_typed_let() {
        let source = "
            packet Header { kind: bits[16] dst: ip4_addr } in
            let main : Header = kind = 0X0800 in
            main
        ";

        let (name, fields, body) = match parse(source).unwrap() {
            Expr::Packet { name, fields, body } => (name, fields, body),
            other => panic!("expected a packet declaration, got {other:?}"),
        };
        assert_eq!(name, "Header");

        let (kind, dst) = match fields.as_slice() {
            [kind, dst] => (kind, dst),
            other => panic!("expected two fields, got {other:?}"),
        };
        assert_eq!(kind.name, "kind");
        assert!(matches!(kind.ty, FieldType::Bits(width) if width.get() == 16));
        assert_eq!(dst.name, "dst");
        assert!(matches!(dst.ty, FieldType::Ipv4Addr));

        let (name, packet_type, policy, body) = match *body {
            Expr::Let {
                name,
                packet_type: PacketType::Name(packet_type),
                policy,
                body,
            } => (name, packet_type, policy, body),
            other => panic!("expected a let expression with a named packet type, got {other:?}"),
        };
        assert_eq!(name, "main");
        assert_eq!(packet_type, "Header");
        assert!(matches!(
            policy,
            Policy::Test(field, FieldLiteral::Hex(value))
                if field == "kind" && value == "0800"
        ));
        assert!(matches!(*body, Expr::Var(name) if name == "main"));
    }

    #[test]
    fn parses_field_literals() {
        assert!(matches!(
            parse_policy("kind = 42"),
            Policy::Test(_, FieldLiteral::Decimal(value)) if value == "42"
        ));
        assert!(matches!(
            parse_policy("kind := 0b0101"),
            Policy::Assign(field, FieldLiteral::Binary(value))
                if field == "kind" && value == "0101"
        ));
        assert!(matches!(
            parse_policy("dst = 10.0.0.1"),
            Policy::Test(_, FieldLiteral::Ipv4(value)) if value == "10.0.0.1"
        ));
    }

    #[test]
    fn respects_operator_precedence() {
        let (drop, sequence) = match parse_policy("0 + !p as Ethernet<IPv4<TCP>>*; dup") {
            Policy::Union(drop, sequence) => (drop, sequence),
            other => panic!("expected '+' at the root, got {other:?}"),
        };
        assert!(matches!(*drop, Policy::Drop));

        let (left, right) = match *sequence {
            Policy::Seq(left, right) => (left, right),
            other => panic!("expected ';' inside '+', got {other:?}"),
        };
        assert!(matches!(*right, Policy::Dup));

        let operand = match *left {
            Policy::Neg(operand) => operand,
            other => panic!("expected '!' inside ';', got {other:?}"),
        };
        let operand = match *operand {
            Policy::Star(operand) => operand,
            other => panic!("expected '*' inside '!', got {other:?}"),
        };
        let (operand, outer, inner) = match *operand {
            Policy::As(operand, PacketType::App(outer, inner)) => (operand, outer, inner),
            other => panic!("expected 'as' with a nested packet type inside '*', got {other:?}"),
        };
        assert!(matches!(*operand, Policy::Var(name) if name == "p"));
        assert_eq!(outer, "Ethernet");
        assert!(matches!(
            *inner,
            PacketType::App(name, child)
                if name == "IPv4"
                    && matches!(child.as_ref(), PacketType::Name(name) if name == "TCP")
        ));
    }

    #[test]
    fn respects_associativity_and_parentheses() {
        assert!(matches!(
            parse_policy("0 + 1 + dup"),
            Policy::Union(left, _) if matches!(*left, Policy::Union(..))
        ));
        assert!(matches!(
            parse_policy("0; 1; dup"),
            Policy::Seq(left, _) if matches!(*left, Policy::Seq(..))
        ));
        assert!(matches!(
            parse_policy("(0 + 1); dup"),
            Policy::Seq(left, _) if matches!(*left, Policy::Union(..))
        ));
    }

    #[test]
    fn rejects_invalid_syntax() {
        for (source, expected) in [
            ("packet Header {} in main", "Expected a name"),
            ("packet Header { kind: bits[0] } in main", "Bit width"),
            ("let main : Ethernet<IPv4 = 1 in main", "Expected '>'"),
            ("let main : Header = (0 + 1 in main", "Expected ')'"),
            ("let main : Header = 1 in", "Expected an expression"),
        ] {
            let error = parse(source).expect_err(source);
            assert!(error.message.contains(expected), "{source:?}: {error:?}");
        }
    }

    #[test]
    fn reports_invalid_literal_span() {
        let source = "let main : Header =\n  dst = 0b102 in main";
        let error = parse(source).unwrap_err();

        assert!(error.message.contains("Invalid literal"));
        assert_eq!((error.span.start.line, error.span.start.column), (2, 9));
        assert_eq!(
            &source[error.span.start.offset..error.span.end.offset],
            "0b102"
        );
    }
}
