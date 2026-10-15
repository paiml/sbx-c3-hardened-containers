//! S4 falsifier: this test calls nothing, so a coverage run restricted to it
//! must report 0% and fail the 100% bar. scripts/coverage.sh requires that.
#[test]
fn calls_nothing() {}
