//! The README of the repository against the example it shows.

const README: &str = include_str!("../../../README.md");
const EXAMPLE: &str = include_str!("../examples/readme.rs");

#[test]
fn readme_shows_the_example_this_crate_compiles() {
    let body = EXAMPLE.lines().skip_while(|line| *line != "fn main() {");
    let body = body.skip(1).take_while(|line| *line != "}");
    let shown: Vec<&str> = body
        .map(|line| line.strip_prefix("    ").unwrap_or(line))
        .collect();

    let readme: Vec<&str> = README.lines().collect();

    assert!(shown.len() > 5);
    assert!(readme.windows(shown.len()).any(|lines| lines == shown));
}
