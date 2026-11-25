use pcdx_recovery::{Error, ResourceId, Result, Store};
use std::path::PathBuf;

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or(Error::Invalid("missing command"))?;
    let dir = PathBuf::from(
        args.next()
            .ok_or(Error::Invalid("missing simulation directory"))?,
    );
    if command == "status" && args.len() == 0 {
        for (id, state) in Store::open(&dir)?.transactions() {
            println!("{id} {state:?}")
        }
    } else if command == "rollback" {
        let id = args
            .next()
            .and_then(|s| s.to_str()?.parse::<u64>().ok())
            .ok_or(Error::Invalid("expected transaction number"))?;
        let selected = args
            .map(|s| ResourceId::new(s.to_str().ok_or(Error::Invalid("invalid identifier"))?))
            .collect::<Result<Vec<_>>>()?;
        Store::open(&dir)?.rollback(id, &selected)?;
        println!("Simulated recovery complete / اكتمل استرداد المحاكاة");
    } else {
        return Err(Error::Invalid("invalid command or arguments"));
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Simulation error / خطأ في المحاكاة — {e}\nstatus DIR | rollback DIR TX [RESOURCE ...]");
            std::process::ExitCode::FAILURE
        }
    }
}
