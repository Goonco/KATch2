#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(non_snake_case)]

use crate::expr::Expr;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

mod aut;
mod desugar;
mod expr;
mod fuzz;
mod parser;
mod pre;
mod sp;
mod spp;
mod ui;
mod viz;

use katch2::netpackat;

/// KATch2: A symbolic automata toolkit for NetKAT expressions
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Parse and process NetKAT expressions from a file or directory,
    /// generating a static HTML report in the specified output directory.
    Parse {
        /// The file or directory path to parse.
        path: PathBuf,
        /// The base directory for outputting the static HTML reports.
        #[arg(short, long, value_name = "DIR", default_value = "./out")]
        out_dir: PathBuf,
    },

    /// Generate one mutant from a NetPacKAT file.
    Mutate {
        path: PathBuf,

        #[arg(long, default_value_t = 0)]
        seed: u64,
    },

    /// Generate the same number of mutants for every seed.nk2 under a directory.
    MutateSeeds {
        #[arg(default_value = "src/netpackat/mutate/data/seeds")]
        root: PathBuf,

        #[arg(long)]
        count: usize,

        #[arg(long, default_value_t = 0)]
        seed: u64,

        #[arg(long)]
        out_dir: PathBuf,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Parse { path, out_dir } => {
            if !path.exists() {
                eprintln!("Error: Path \"{}\" does not exist.", path.display());
                std::process::exit(1);
            }

            // Ensure the base output directory exists
            if let Err(e) = fs::create_dir_all(&out_dir) {
                eprintln!(
                    "Error: Could not create output directory \"{}\": {}",
                    out_dir.display(),
                    e
                );
                std::process::exit(1);
            }

            if path.is_dir() {
                process_directory(&path, &out_dir);
            } else if path.is_file() {
                process_file(&path, &out_dir);
            } else {
                eprintln!(
                    "Error: Path \"{}\" is neither a file nor a directory.",
                    path.display()
                );
                std::process::exit(1);
            }
        }
        Commands::Mutate { path, seed } => mutate_netpackat_file(&path, seed)?,
        Commands::MutateSeeds {
            root,
            count,
            seed,
            out_dir,
        } => mutate_netpackat_seeds(&root, &out_dir, seed, count)?,
    }
    Ok(())
}

fn generate_netpackat_mutants(
    path: &Path,
    seed: u64,
    count: usize,
) -> std::io::Result<Vec<netpackat::mutate::mutator::Mutant>> {
    use netpackat::mutate::mutator::mutate;
    use std::{collections::HashMap, io};

    let source = fs::read_to_string(path)?;
    let invalid_data = |message| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {message}", path.display()),
        )
    };
    let ast = netpackat::parse(&source).map_err(|err| invalid_data(err.message))?;
    mutate(&ast, &HashMap::new(), seed, count).map_err(|err| invalid_data(err.message))
}

fn mutate_netpackat_file(path: &Path, seed: u64) -> std::io::Result<()> {
    use netpackat::mutate::pretty::pretty_print;

    let mutants = generate_netpackat_mutants(path, seed, 1)?;
    let mutant = mutants
        .first()
        .ok_or_else(|| std::io::Error::other("No applicable mutation"))?;
    print!("{}", pretty_print(&mutant.expr));
    Ok(())
}

fn mutate_netpackat_seeds(root: &Path, out_dir: &Path, seed: u64, count: usize) -> std::io::Result<()> {
    use netpackat::mutate::pretty::pretty_print;
    use std::io;

    let mut batches = Vec::new();
    for entry in WalkDir::new(root).min_depth(2).sort_by_file_name() {
        let entry = entry.map_err(io::Error::other)?;
        if !entry.file_type().is_file() || entry.file_name() != "seed.nk2" {
            continue;
        }

        let path = entry.path();
        let mutants = generate_netpackat_mutants(path, seed, count)?;
        if mutants.len() != count {
            return Err(io::Error::other(format!(
                "{}: requested {count} mutants, only {} available",
                path.display(),
                mutants.len(),
            )));
        }

        let relative_path = path.strip_prefix(root).map_err(io::Error::other)?;
        let seed_dir = relative_path.parent().expect("seed.nk2 has a parent");
        batches.push((out_dir.join(seed_dir), mutants));
    }

    if batches.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no seed.nk2 files under {}", root.display()),
        ));
    }

    if let Some(parent) = out_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(out_dir)?;

    for (directory, mutants) in batches {
        fs::create_dir_all(&directory)?;
        for (index, mutant) in mutants.into_iter().enumerate() {
            let path = directory.join(format!("mutant-{:03}.nk2", index + 1));
            fs::write(path, pretty_print(&mutant.expr))?;
        }
    }
    Ok(())
}

fn process_directory(dir_path: &Path, out_dir: &Path) {
    println!("Processing directory: {}", dir_path.display());
    let mut found_k2_files = false;
    for entry in WalkDir::new(dir_path).into_iter().filter_map(|e| e.ok()) {
        let current_path = entry.path();
        if current_path.is_file() {
            if let Some(ext) = current_path.extension() {
                if ext == "k2" {
                    found_k2_files = true;
                    process_file(current_path, out_dir);
                }
            }
        }
    }
    if !found_k2_files {
        println!("No .k2 files found in directory: {}", dir_path.display());
    }
}

fn process_file(file_path: &Path, out_dir: &Path) {
    println!("--- Processing file: {} ---", file_path.display());
    match fs::read_to_string(file_path) {
        Ok(content) => {
            match crate::parser::parse_expressions(&content) {
                Ok(expressions) => {
                    if expressions.is_empty() {
                        println!("No expressions found or parsed in {}.", file_path.display());
                    } else {
                        println!(
                            "Parsed {} expressions from {}.",
                            expressions.len(),
                            file_path.display()
                        );

                        // Desugar all expressions
                        let mut desugared_expressions = Vec::new();
                        for (i, expr) in expressions.iter().enumerate() {
                            match crate::desugar::desugar(expr) {
                                Ok(desugared) => desugared_expressions.push(desugared),
                                Err(e) => {
                                    eprintln!(
                                        "  Error desugaring expression {} in {}: {}",
                                        i + 1,
                                        file_path.display(),
                                        e
                                    );
                                    // Skip this expression but continue with others
                                }
                            }
                        }

                        if desugared_expressions.is_empty() {
                            println!(
                                "No valid expressions after desugaring in {}.",
                                file_path.display()
                            );
                        } else {
                            let source_file_name = file_path
                                .file_name()
                                .unwrap_or_else(|| std::ffi::OsStr::new("unknown.k2"))
                                .to_string_lossy();

                            println!("Generating static site for {}...", source_file_name);
                            if let Err(e) = crate::ui::generate_static_site(
                                &desugared_expressions,
                                &source_file_name,
                                out_dir,
                            ) {
                                eprintln!(
                                    "  Error generating static site for {}: {}",
                                    source_file_name, e
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("  Error parsing file {}: {}", file_path.display(), e);
                }
            }
        }
        Err(e) => {
            eprintln!("  Error reading file {}: {}", file_path.display(), e);
        }
    }
    println!("--- Finished processing file: {} ---", file_path.display());
}
