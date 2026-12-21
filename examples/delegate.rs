//! Unix interop harness for disposable test material only.
use biscuit_embedded::{MAX_TOKEN, Root, seal_for_read};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut root = [0; 32];
    input.read_exact(&mut root)?;
    let mut parent = Zeroizing::new([0u8; MAX_TOKEN + 1]);
    let mut len = 0;
    while len < parent.len() {
        let n = input.read(&mut parent[len..])?;
        if n == 0 {
            break;
        }
        len += n;
    }
    let mut seed = Zeroizing::new([0; 32]);
    std::fs::File::open("/dev/urandom")?.read_exact(&mut *seed)?;
    let mut output = [0; MAX_TOKEN];
    let child = seal_for_read(
        &parent[..len],
        Root::new(&root),
        &[],
        &seed,
        &mut [0; MAX_TOKEN + 256],
        &mut output,
    );
    io::stdout().write_all(child.map_err(|_| io::Error::other("delegation refused"))?)
}
