use rcurl::run_args;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_args(&args).await {
        Ok(Some(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            let (silent, show_error) = match rcurl::cli::parse_cli_args(&args) {
                Ok(rcurl::cli::CliAction::Run(g)) => (g.silent, g.show_error),
                _ => {
                    let mut s = false;
                    let mut se = false;
                    for a in &args {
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
            };
            if !silent || show_error {
                eprintln!("{err}");
            }
            let code = err.code.code().clamp(1, 255) as u8;
            ExitCode::from(code)
        }
    }
}
