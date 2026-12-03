use std::collections::{HashMap, HashSet};

use rand::{SeedableRng, rngs::StdRng, seq::SliceRandom};

use crate::netpackat::ast::{Expr, FieldLiteral, Id, PacketType, Policy};
use crate::netpackat::typecheck::{TypeError, literal_bits, typecheck};

#[derive(Debug)]
pub struct Mutant {
    pub expr: Expr,
    pub mutation: Mutation,
}

#[derive(Debug, Clone)]
pub struct Mutation {
    /// Zero-based index among the program's let bindings.
    pub let_index: usize,
    /// Path from the root of the selected binding's policy.
    pub policy_path: Vec<PolicyStep>,
    pub kind: MutationKind,
}

#[derive(Debug, Clone, Copy)]
pub enum Side {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy)]
pub enum PolicyStep {
    Branch(Side),
    Inner,
}

#[derive(Debug, Clone)]
pub enum MutationKind {
    ReplaceConstant(FieldLiteral),
    RemoveBranch { removed: Side },
    RemoveGuard,
}

pub fn mutate(
    ast: &Expr,
    literal_candidates: &HashMap<(PacketType, Id), Vec<FieldLiteral>>,
    rng_seed: u64,
    limit: usize,
) -> Result<Vec<Mutant>, TypeError> {
    Mutator { literal_candidates }.run(ast, rng_seed, limit)
}

struct Mutator<'a> {
    literal_candidates: &'a HashMap<(PacketType, Id), Vec<FieldLiteral>>,
}

impl Mutator<'_> {
    fn run(&self, ast: &Expr, rng_seed: u64, limit: usize) -> Result<Vec<Mutant>, TypeError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        typecheck(ast)?;

        let mut candidates = self.collect_candidates(ast);
        candidates.shuffle(&mut StdRng::seed_from_u64(rng_seed));

        let mut mutants = Vec::with_capacity(limit.min(candidates.len()));
        for mutation in candidates {
            let expr = self.apply_mutation(ast, &mutation);
            if typecheck(&expr).is_err() {
                continue;
            }

            mutants.push(Mutant { expr, mutation });
            if mutants.len() == limit {
                break;
            }
        }

        Ok(mutants)
    }

    fn collect_candidates(&self, ast: &Expr) -> Vec<Mutation> {
        let mut collector = CandidateCollector {
            literal_candidates: self.literal_candidates,
            predicates: HashMap::new(),
            mutations: Vec::new(),
            let_index: 0,
            path: Vec::new(),
        };

        let mut expr = ast;
        loop {
            match expr {
                Expr::Var(_) => return collector.mutations,
                Expr::Packet { body, .. } => expr = body,
                Expr::Let {
                    name,
                    packet_type,
                    policy,
                    body,
                } => {
                    collector.collect_policy(policy, packet_type);
                    let is_predicate = collector.is_predicate(policy);
                    collector.predicates.insert(name, is_predicate);
                    collector.let_index += 1;
                    expr = body;
                }
            }
        }
    }

    fn apply_mutation(&self, ast: &Expr, mutation: &Mutation) -> Expr {
        let mut let_index = 0;
        Self::rewrite_expr(ast, mutation, &mut let_index)
    }

    fn rewrite_expr(expr: &Expr, mutation: &Mutation, let_index: &mut usize) -> Expr {
        match expr {
            Expr::Var(name) => Expr::Var(name.clone()),
            Expr::Packet { name, fields, body } => Expr::Packet {
                name: name.clone(),
                fields: fields.clone(),
                body: Box::new(Self::rewrite_expr(body, mutation, let_index)),
            },
            Expr::Let {
                name,
                packet_type,
                policy,
                body,
            } => {
                let mut policy = policy.clone();
                if *let_index == mutation.let_index {
                    let target = policy_at_path(&mut policy, &mutation.policy_path);
                    *target = match (&*target, &mutation.kind) {
                        (Policy::Test(field, _), MutationKind::ReplaceConstant(literal)) => {
                            Policy::Test(field.clone(), literal.clone())
                        }
                        (Policy::Assign(field, _), MutationKind::ReplaceConstant(literal)) => {
                            Policy::Assign(field.clone(), literal.clone())
                        }
                        (
                            Policy::Union(_, right),
                            MutationKind::RemoveBranch {
                                removed: Side::Left,
                            },
                        )
                        | (
                            Policy::Union(right, _),
                            MutationKind::RemoveBranch {
                                removed: Side::Right,
                            },
                        )
                        | (Policy::Seq(_, right), MutationKind::RemoveGuard) => (**right).clone(),
                        _ => unreachable!("candidate no longer matches its policy"),
                    };
                }

                *let_index += 1;
                Expr::Let {
                    name: name.clone(),
                    packet_type: packet_type.clone(),
                    policy,
                    body: Box::new(Self::rewrite_expr(body, mutation, let_index)),
                }
            }
        }
    }
}

struct CandidateCollector<'config, 'ast> {
    literal_candidates: &'config HashMap<(PacketType, Id), Vec<FieldLiteral>>,
    predicates: HashMap<&'ast str, bool>,
    mutations: Vec<Mutation>,
    let_index: usize,
    path: Vec<PolicyStep>,
}

impl CandidateCollector<'_, '_> {
    fn collect_policy(&mut self, policy: &Policy, packet_type: &PacketType) {
        use Policy::*;

        match policy {
            Test(field, literal) | Assign(field, literal) => {
                self.collect_constants(packet_type, field, literal);
            }
            Union(left, right) => {
                self.record(MutationKind::RemoveBranch {
                    removed: Side::Left,
                });
                self.record(MutationKind::RemoveBranch {
                    removed: Side::Right,
                });
                self.collect_child(PolicyStep::Branch(Side::Left), left, packet_type);
                self.collect_child(PolicyStep::Branch(Side::Right), right, packet_type);
            }
            Seq(left, right) => {
                if !matches!(left.as_ref(), Id) && self.is_predicate(left) {
                    self.record(MutationKind::RemoveGuard);
                }
                self.collect_child(PolicyStep::Branch(Side::Left), left, packet_type);
                self.collect_child(PolicyStep::Branch(Side::Right), right, packet_type);
            }
            Neg(inner) | Star(inner) => {
                self.collect_child(PolicyStep::Inner, inner, packet_type);
            }
            As(inner, target) => {
                let child_type = match target {
                    PacketType::Name(_) => target,
                    PacketType::App(_, inner_type) => inner_type,
                };
                self.collect_child(PolicyStep::Inner, inner, child_type);
            }
            Drop | Id | Var(_) | Dup => {}
        }
    }

    fn collect_constants(&mut self, packet_type: &PacketType, field: &str, literal: &FieldLiteral) {
        let key = (packet_type.clone(), field.to_owned());
        let Some(replacements) = self.literal_candidates.get(&key) else {
            return;
        };

        // Compare the parsed bit representation, including any explicit literal width.
        let mut seen: HashSet<_> = literal_bits(field, literal, u32::MAX)
            .ok()
            .into_iter()
            .collect();
        for replacement in replacements {
            if let Ok(bits) = literal_bits(field, replacement, u32::MAX) {
                if seen.insert(bits) {
                    self.record(MutationKind::ReplaceConstant(replacement.clone()));
                }
            }
        }
    }

    fn collect_child(&mut self, step: PolicyStep, child: &Policy, packet_type: &PacketType) {
        self.path.push(step);
        self.collect_policy(child, packet_type);
        self.path.pop();
    }

    fn record(&mut self, kind: MutationKind) {
        self.mutations.push(Mutation {
            let_index: self.let_index,
            policy_path: self.path.clone(),
            kind,
        });
    }

    fn is_predicate(&self, policy: &Policy) -> bool {
        use Policy::*;

        match policy {
            Drop | Id | Test(..) => true,
            Var(name) => self.predicates.get(name.as_str()).copied().unwrap_or(false),
            As(inner, _) | Neg(inner) => self.is_predicate(inner),
            Seq(left, right) | Union(left, right) => {
                self.is_predicate(left) && self.is_predicate(right)
            }
            Assign(..) | Dup | Star(_) => false,
        }
    }
}

fn policy_at_path<'a>(mut policy: &'a mut Policy, path: &[PolicyStep]) -> &'a mut Policy {
    for step in path {
        policy = match (policy, step) {
            (Policy::Union(left, _) | Policy::Seq(left, _), PolicyStep::Branch(Side::Left)) => left,
            (Policy::Union(_, right) | Policy::Seq(_, right), PolicyStep::Branch(Side::Right)) => {
                right
            }
            (
                Policy::As(inner, _) | Policy::Neg(inner) | Policy::Star(inner),
                PolicyStep::Inner,
            ) => inner,
            _ => unreachable!("candidate has an invalid policy path"),
        };
    }
    policy
}
