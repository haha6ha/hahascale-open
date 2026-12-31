//! For tests with a control server: serves with each token that it is given, and says when it needs another.
use hahascale_links::{Agent, Options};
use std::{io::BufRead, thread, time::Duration};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = std::fs::read(&args[3]).unwrap();
    let mut agent = Agent::new(move || Options { server: args[0].clone(), port: args[1].parse().unwrap(), folder: args[2].clone().into(), root: Some(root.clone()) });
    agent.set(true);
    let mut lines = std::io::stdin().lock().lines();
    loop {
        while !agent.due() {
            thread::sleep(Duration::from_millis(50));
        }
        println!("token");
        let Some(Ok(token)) = lines.next() else { return };
        agent.opened(&token);
    }
}
