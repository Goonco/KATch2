//! Compare the desugared ASTs of a NetPacKAT file and a `.k2` file.
//! Run with `cargo run --example compare_netpackat_ast -- INPUT.netpackat EXPECTED.k2`.

use clap::Parser;
use katch2::{
    desugar::desugar,
    expr::Expr,
    netpackat::{self, transpiler::transpile},
    parser::parse_expressions,
};
use std::{
    error::Error,
    fs,
    path::PathBuf,
    process::{Command, ExitCode},
};

#[derive(Parser)]
struct Args {
    netpackat: PathBuf,
    k2: PathBuf,
}

fn main() -> ExitCode {
    match compare_files(&Args::parse()) {
        Ok(true) => {
            println!("ASTs match");
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn compare_files(args: &Args) -> Result<bool, Box<dyn Error>> {
    let reference_source =
        fs::read_to_string(&args.k2).map_err(|error| format!("{}: {error}", args.k2.display()))?;
    let reference = parse_expressions(&reference_source)
        .map_err(|error| format!("{}: {error}", args.k2.display()))?;
    let [expected] = reference.as_slice() else {
        return Err(format!(
            "{}: expected one policy, found {}",
            args.k2.display(),
            reference.len()
        )
        .into());
    };

    let source = fs::read_to_string(&args.netpackat)
        .map_err(|error| format!("{}: {error}", args.netpackat.display()))?;
    let typed = netpackat::parse(&source).map_err(|error| {
        format!(
            "{}:{}:{}: {}",
            args.netpackat.display(),
            error.span.start.line,
            error.span.start.column,
            error.message
        )
    })?;
    let resolved = netpackat::typecheck(&typed)
        .map_err(|error| format!("{}: {}", args.netpackat.display(), error.message))?;
    let actual = transpile(resolved)
        .map_err(|error| format!("{}: {error:?}", args.netpackat.display()))?;

    let expected = desugar(expected).map_err(|error| format!("{}: {error}", args.k2.display()))?;
    let actual =
        desugar(&actual).map_err(|error| format!("{}: {error}", args.netpackat.display()))?;
    compare_asts(&expected, &actual)
}

fn compare_asts(expected: &Expr, actual: &Expr) -> Result<bool, Box<dyn Error>> {
    if expected == actual {
        return Ok(true);
    }

    let temp = Command::new("mktemp").arg("-d").output()?;
    if !temp.status.success() {
        return Err(format!("mktemp: {}", String::from_utf8_lossy(&temp.stderr)).into());
    }
    let dir = PathBuf::from(String::from_utf8(temp.stdout)?.trim_end_matches('\n'));
    let expected_file = dir.join("expected.ast");
    let actual_file = dir.join("actual.ast");

    let diff = (|| {
        fs::write(&expected_file, format!("{expected:#?}\n"))?;
        fs::write(&actual_file, format!("{actual:#?}\n"))?;
        Command::new("diff")
            .args(["-u", "-L", "expected (.k2)", "-L", "actual (NetPacKAT)"])
            .arg(&expected_file)
            .arg(&actual_file)
            .status()
    })();
    let cleanup = fs::remove_dir_all(&dir);
    let status = diff?;
    cleanup?;
    if status.code() != Some(1) {
        return Err(format!("diff exited with {status}").into());
    }
    Ok(false)
}
