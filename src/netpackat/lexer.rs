use std::iter::Peekable;
use std::str::Chars;

use crate::parser::{ParseError, Position, Span};

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

impl Token {
    pub(crate) fn new(kind: TokenKind, span: Span) -> Self {
        Token { kind, span }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Packet,
    Let,
    In,
    Bits,
    Ip4Addr,
    Dup,
    As,

    Id(String),
    Number(String),
    BinaryLiteral(String),
    HexLiteral(String),
    IpLiteral(String),

    Colon,     // :
    Assign,    // :=
    Eq,        // =
    Plus,      // +
    Not,       // !
    Semicolon, // ;
    Star,      // *

    LParen,   // (
    RParen,   // )
    LBracket, // [
    RBracket, // ]
    LBrace,   // {
    RBrace,   // }
    Lt,       // <
    Gt,       // >

    Eof,
}

pub struct Lexer<'a> {
    iter: Peekable<Chars<'a>>,
    current_pos: Position,
    iterator_has_yielded_eof: bool,
}

impl<'a> Lexer<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            iter: input.chars().peekable(),
            current_pos: Position::new(0, 1, 1),
            iterator_has_yielded_eof: false,
        }
    }

    pub fn next_token(&mut self) -> Result<Token, ParseError> {
        self.skip_whitespace();

        let start_pos = self.current_pos;

        match self.next_char_with_pos() {
            None => Ok(Token::new(
                TokenKind::Eof,
                Span::new(start_pos, self.current_pos),
            )),
            Some((c, _char_start_pos)) => {
                // _char_start_pos is same as start_pos due to skip_whitespace
                let kind = match c {
                    '0'..='9' => self.read_literal(c, start_pos)?,
                    'a'..='z' | 'A'..='Z' | '_' => {
                        let mut ident = c.to_string();
                        while let Some(&next) = self.peek_char() {
                            if !(next.is_ascii_alphanumeric() || next == '_') {
                                break;
                            }
                            self.next_char_with_pos();
                            ident.push(next);
                        }

                        match ident.as_str() {
                            "packet" => TokenKind::Packet,
                            "let" => TokenKind::Let,
                            "bits" => TokenKind::Bits,
                            "ip4_addr" => TokenKind::Ip4Addr,
                            "in" => TokenKind::In,
                            "dup" => TokenKind::Dup,
                            "as" => TokenKind::As,
                            _ => TokenKind::Id(ident),
                        }
                    }
                    ':' if self.peek_char() == Some(&'=') => {
                        self.next_char_with_pos();
                        TokenKind::Assign
                    }
                    ':' => TokenKind::Colon,
                    '=' => TokenKind::Eq,
                    '+' => TokenKind::Plus,
                    '!' => TokenKind::Not,
                    ';' => TokenKind::Semicolon,
                    '*' => TokenKind::Star,
                    '(' => TokenKind::LParen,
                    ')' => TokenKind::RParen,
                    '[' => TokenKind::LBracket,
                    ']' => TokenKind::RBracket,
                    '{' => TokenKind::LBrace,
                    '}' => TokenKind::RBrace,
                    '<' => TokenKind::Lt,
                    '>' => TokenKind::Gt,
                    _ => {
                        return Err(ParseError::new(
                            format!("Unexpected character: {c}"),
                            Span::new(start_pos, self.current_pos),
                        ));
                    }
                };
                Ok(Token::new(kind, Span::new(start_pos, self.current_pos)))
            }
        }
    }

    fn skip_whitespace(&mut self) {
        while self.peek_char().is_some_and(|ch| ch.is_whitespace()) {
            self.next_char_with_pos();
        }
    }

    fn peek_char(&mut self) -> Option<&char> {
        self.iter.peek()
    }

    fn next_char_with_pos(&mut self) -> Option<(char, Position)> {
        let start_pos = self.current_pos;
        match self.iter.next() {
            Some(c) => {
                self.current_pos.advance(c);
                Some((c, start_pos))
            }
            None => None,
        }
    }

    fn read_literal(&mut self, first: char, start_pos: Position) -> Result<TokenKind, ParseError> {
        let mut literal = first.to_string();
        while let Some(&next) = self.peek_char() {
            if !(next.is_ascii_alphanumeric() || matches!(next, '_' | '.')) {
                break;
            }
            self.next_char_with_pos();
            literal.push(next);
        }

        let is_decimal = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if let Some(digits) = literal.strip_prefix("0b") {
            if !digits.is_empty() && digits.bytes().all(|b| matches!(b, b'0' | b'1')) {
                return Ok(TokenKind::BinaryLiteral(digits.to_owned()));
            }
        } else if let Some(digits) = literal
            .strip_prefix("0x")
            .or_else(|| literal.strip_prefix("0X"))
        {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(TokenKind::HexLiteral(digits.to_owned()));
            }
        } else if is_decimal(&literal) {
            return Ok(TokenKind::Number(literal));
        } else {
            let mut octets = literal.split('.');
            if (0..4).all(|_| octets.next().is_some_and(is_decimal)) && octets.next().is_none() {
                return Ok(TokenKind::IpLiteral(literal));
            }
        }

        Err(ParseError::new(
            format!("Invalid literal: {literal}"),
            Span::new(start_pos, self.current_pos),
        ))
    }
}

impl Iterator for Lexer<'_> {
    type Item = Result<Token, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.iterator_has_yielded_eof {
            return None;
        }

        let result = self.next_token();
        if matches!(&result, Ok(token) if token.kind == TokenKind::Eof) {
            self.iterator_has_yielded_eof = true;
        }
        Some(result)
    }
}
