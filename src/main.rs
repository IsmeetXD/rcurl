use rcurl::cli::{CliAction, parse_cli_args};
use rcurl::error::CurlCode;
use rcurl::run_global;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&args) {
        Ok(CliAction::ExitOk(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(CliAction::Run(global)) => match run_global(&global).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                if !global.silent || global.show_error {
                    eprintln!("{err}");
                }
                let code = err.code.code().clamp(1, 255) as u8;
                ExitCode::from(code)
            }
        },
        Err(err) => {
            let (silent, show_error) = scan_silent_flags(&args);
            if !silent || show_error {
                eprintln!("{err}");
            }
            let code = match err.code {
                CurlCode::NotBuiltIn => CurlCode::NotBuiltIn.code(),
                _ => 2,
            }
            .clamp(1, 255) as u8;
            ExitCode::from(code)
        }
    }
}

fn scan_silent_flags(args: &[String]) -> (bool, bool) {
    let mut s = false;
    let mut se = false;
    for a in args {
        if a == "--silent" {
            s = true;
        } else if a == "--no-silent" {
            s = false;
        } else if a == "--show-error" {
            se = true;
        } else if a == "--no-show-error" {
            se = false;
        } else if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
            for ch in a[1..].chars() {
                if ch == 's' {
                    s = true;
                } else if ch == 'S' {
                    se = true;
                }
            }
        }
    }
    (s, se)
}
