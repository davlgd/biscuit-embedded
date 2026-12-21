mod common;
use biscuit_embedded::{Decision, Result, Root, Workspace, verify};

fn receive(raw: &[u8], op: &str) -> Result<Decision> {
    let root = Root::new(include_bytes!("../tests/data/root.pub"));
    let mut scratch = [0; 512];
    let chain = verify(raw, root, &[], &mut scratch)?;
    common::decide(&mut const { Workspace::new() }, &chain, op)
}

fn main() -> Result<()> {
    let mut rx = [0; 1024];
    // Each request ends the borrow before the receive buffer is refilled.
    for (token, op, want) in [
        (
            &include_bytes!("../tests/data/1.bc")[..],
            "record",
            Decision::Allow { policy: 0 },
        ),
        (
            include_bytes!("../tests/data/6.bc"),
            "record",
            Decision::FailedCheck { check: 0 },
        ),
        (
            include_bytes!("../tests/data/6.bc"),
            "read",
            Decision::Allow { policy: 0 },
        ),
        (
            include_bytes!("../tests/data/1.bc"),
            "erase",
            Decision::NoMatch,
        ),
    ] {
        rx[..token.len()].copy_from_slice(token);
        let decision = receive(&rx[..token.len()], op)?;
        assert_eq!(decision, want);
        println!("{} bytes, {op} -> {decision:?}", token.len());
    }
    Ok(())
}
