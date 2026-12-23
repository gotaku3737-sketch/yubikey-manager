use std::process::ExitCode;

use clap::Parser;
use ykman_rotate::cli;
use ykman_rotate::cli::args::Cli;
use ykman_rotate::cli::output;
use ykman_rotate::error::RotateError;

fn run_main() -> anyhow::Result<Option<i32>> {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            err.print()?;
            return Ok(Some(err.exit_code()));
        }
    };

    let json = cli.json;
    if let Err(err) = cli::run(cli) {
        if json {
            output::print_json_err(&err);
        } else {
            eprintln!("error: {err}");
        }
        return Ok(Some(err.exit_code()));
    }

    Ok(None)
}

fn main() -> ExitCode {
    match run_main() {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(code)) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            let rotate_err = RotateError::Io(std::io::Error::other(err.to_string()));
            eprintln!("error: {rotate_err}");
            ExitCode::from(rotate_err.exit_code() as u8)
        }
    }
}
