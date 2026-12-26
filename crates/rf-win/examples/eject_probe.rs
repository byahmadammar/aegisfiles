//! Which device Windows would be asked to let go for a drive letter. Only looks: nothing is ejected.
//! `cargo run -p rf-win --example eject_probe -- D`

#[cfg(windows)]
mod win_example {
pub(super) fn main() {
    let letter = std::env::args()
        .nth(1)
        .and_then(|a| a.chars().next())
        .unwrap_or('C');
    println!("{}", rf_win::device_eject::describe(letter));
}
}

#[cfg(windows)]
fn main() {
    win_example::main()
}

#[cfg(not(windows))]
fn main() {}
