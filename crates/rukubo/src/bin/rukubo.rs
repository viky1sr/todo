//! Foreground supervisor for a private Kubo daemon, owned by Rust.

use rukubo::{DevSwarm, Rukubo};
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "dev-swarm") {
        return dev_swarm(&args[1..]);
    }
    let command = args.first().cloned().unwrap_or_else(|| "run".into());
    let rukubo = match Rukubo::from_env() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("rukubo: {error}");
            return ExitCode::FAILURE;
        }
    };
    match command.as_str() {
        "status" => match rukubo.status() {
            Ok(status) => {
                println!(
                    "running={} repository={}",
                    status.running, status.repository
                );
                if status.running {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("rukubo: {error}");
                ExitCode::FAILURE
            }
        },
        "run" | "restart" => match if command == "restart" {
            rukubo.restart()
        } else {
            rukubo.start()
        } {
            Ok(status) => {
                println!("private Kubo running from {}", status.repository);
                loop {
                    std::thread::sleep(Duration::from_secs(30));
                    match rukubo.status() {
                        Ok(status) if status.running => {}
                        Ok(_) => {
                            eprintln!("rukubo: managed Kubo stopped");
                            return ExitCode::FAILURE;
                        }
                        Err(error) => {
                            eprintln!("rukubo: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            Err(error) => {
                eprintln!("rukubo: {error}");
                ExitCode::FAILURE
            }
        },
        "stop" => match rukubo.stop() {
            Ok(status) => {
                println!("private Kubo stopped from {}", status.repository);
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("rukubo: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!(
                "usage: rukubo [run|stop|restart|status] | dev-swarm [run|start|stop|status]"
            );
            ExitCode::from(2)
        }
    }
}

fn print_dev_status(nodes: &[rukubo::DevNodeStatus]) {
    for node in nodes {
        println!(
            "api=127.0.0.1:{} gateway=127.0.0.1:{} swarm=127.0.0.1:{} running={} repository={}",
            node.api_port,
            node.gateway_port,
            node.swarm_port,
            node.status.running,
            node.status.repository,
        );
    }
}

fn dev_swarm(args: &[String]) -> ExitCode {
    let command = args.first().map(String::as_str).unwrap_or("run");
    let swarm = match DevSwarm::from_env() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("rukubo dev-swarm: {error}");
            return ExitCode::FAILURE;
        }
    };
    match command {
        "start" | "run" => match swarm.start() {
            Ok(nodes) => {
                print_dev_status(&nodes);
                println!("todo-web development endpoint: http://127.0.0.1:5001");
                if command == "start" {
                    return ExitCode::SUCCESS;
                }
                loop {
                    std::thread::sleep(Duration::from_secs(10));
                    match swarm.status() {
                        Ok(nodes) if nodes.iter().all(|node| node.status.running) => {}
                        Ok(nodes) => {
                            print_dev_status(&nodes);
                            eprintln!("rukubo dev-swarm: a managed Kubo node stopped");
                            return ExitCode::FAILURE;
                        }
                        Err(error) => {
                            eprintln!("rukubo dev-swarm: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            Err(error) => {
                eprintln!("rukubo dev-swarm: {error}");
                ExitCode::FAILURE
            }
        },
        "status" => match swarm.status() {
            Ok(nodes) => {
                let all_running = nodes.iter().all(|node| node.status.running);
                print_dev_status(&nodes);
                if all_running {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("rukubo dev-swarm: {error}");
                ExitCode::FAILURE
            }
        },
        "stop" => match swarm.stop() {
            Ok(nodes) => {
                print_dev_status(&nodes);
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("rukubo dev-swarm: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: rukubo dev-swarm [run|start|stop|status]");
            ExitCode::from(2)
        }
    }
}
