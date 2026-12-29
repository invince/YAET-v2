//! Unit tests moved out of src/ (layout: src source, tests tests).

use yaet_connectors::*;


#[test]
fn join_remote_path_is_posix_style() {
    assert_eq!(join_remote_path("/", "etc"), "/etc");
    assert_eq!(join_remote_path("/home/tester", "a.txt"), "/home/tester/a.txt");
    assert_eq!(join_remote_path("/home/tester/", "/a.txt"), "/home/tester/a.txt");
}
