//! Compares our version ordering with that of another program.
//! `ci/test-version-order.sh` uses it.
//!
//! `compare generate SCHEME COUNT` prints pairs of versions, separated by a
//! space. `compare order SCHEME` reads such pairs and prints `<`, `=`, `>` or
//! `!` for each one.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::cmp::Ordering;
use std::io::{self, BufRead};

use hs_vercmp::{Scheme, compare};

/// Small deterministic generator (xorshift64), so failures can be reproduced.
struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits fit") % limit
    }

    fn one<'a>(&mut self, choices: &[&'a str]) -> &'a str {
        choices[self.below(choices.len())]
    }

    fn rpm(&mut self) -> String {
        let mut part = |max: usize| {
            let count = 1 + self.below(max);
            let choices = [
                "0", "1", "2", "9", "10", "05", "a", "b", "rc", "A", ".", ".", "_", "+", "~", "^",
            ];
            let text: String = (0..count).map(|_| self.one(&choices)).collect();
            text
        };
        let (version, release) = (part(6), part(4));
        match self.below(6) {
            0 => format!("1:{version}-{release}"),
            1 => format!("0:{version}-{release}"),
            _ => format!("{version}-{release}.el9"),
        }
    }

    fn apk(&mut self) -> String {
        // Not "00", which apk 2 and apk 3 order differently.
        let numbers = ["0", "1", "2", "9", "10", "05", "01"];
        let mut text = self.one(&numbers).to_owned();
        for _ in 0..self.below(4) {
            text = text + "." + self.one(&numbers);
        }
        text += self.one(&["", "", "", "a", "b", "z"]);
        for _ in 0..self.below(3) {
            text = text
                + "_"
                + self.one(&["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"]);
            text += self.one(&["", "1", "2", "10", "20240101"]);
        }
        text + self.one(&["", "-r0", "-r1", "-r10", "-r2"])
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let scheme = match args.get(2).map(String::as_str) {
        Some("deb") => Scheme::Deb,
        Some("rpm") => Scheme::Rpm,
        Some("apk") => Scheme::Apk,
        _ => panic!("usage: compare generate|order rpm|apk [COUNT]"),
    };
    if args[1] == "generate" {
        let count: usize = args[3].parse().expect("a number");
        let mut rng = Rng(0x5eed_2026_1228);
        for _ in 0..count {
            let mut version = || {
                if scheme == Scheme::Rpm {
                    rng.rpm()
                } else {
                    rng.apk()
                }
            };
            println!("{} {}", version(), version());
        }
        return;
    }
    for line in io::stdin().lock().lines() {
        let line = line.expect("readable input");
        let (a, b) = line.split_once(' ').expect("two versions");
        println!(
            "{}",
            match compare(scheme, a, b) {
                Ok(Ordering::Less) => "<",
                Ok(Ordering::Equal) => "=",
                Ok(Ordering::Greater) => ">",
                Err(_) => "!",
            }
        );
    }
}
