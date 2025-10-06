use clap::{App, Arg, SubCommand};
use colored::*;
use log::{debug, error, info, warn};
use std::path::Path;
use std::process;

mod analyzer;
mod config;
mod formatter;
mod parser;
mod rules;
mod scanner;
mod utils;
mod vulnerability;

use crate::config::Config;
use crate::formatter::{ConsoleFormatter, Formatter, JsonFormatter};
use crate::scanner::Scanner;

fn main() {
    // Initialize logger
    env_logger::init();
    
    // Parse command line arguments
    let matches = App::new("Guardian")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Guardian Security Team")
        .about("High-performance security analysis and vulnerability detection")
        .subcommand(
            SubCommand::with_name("scan")
                .about("Scan files or directories for security vulnerabilities")
                .arg(
                    Arg::with_name("path")
                        .help("File or directory to scan")
                        .required(true)
                        .index(1),
                )
                .arg(
                    Arg::with_name("recursive")
                        .short("r")
                        .long("recursive")
                        .help("Scan directories recursively"),
                )
                .arg(
                    Arg::with_name("ruleset")
                        .long("ruleset")
                        .takes_value(true)
                        .help("Specify ruleset to use (e.g., owasp-top10, cwe-top25)"),
                )
                .arg(
                    Arg::with_name("format")
                        .short("f")
                        .long("format")
                        .takes_value(true)
                        .possible_values(&["text", "json", "sarif"])
                        .default_value("text")
                        .help("Output format"),
                )
                .arg(
                    Arg::with_name("config")
                        .short("c")
                        .long("config")
                        .takes_value(true)
                        .help("Path to configuration file"),
                ),
        )
        .subcommand(
            SubCommand::with_name("fix")
                .about("Apply suggested fixes to security vulnerabilities")
                .arg(
                    Arg::with_name("path")
                        .help("File to fix")
                        .required(true)
                        .index(1),
                )
                .arg(
                    Arg::with_name("dry-run")
                        .long("dry-run")
                        .help("Show fixes without applying them"),
                ),
        )
        .subcommand(
            SubCommand::with_name("rules")
                .about("List available security rules")
                .arg(
                    Arg::with_name("category")
                        .help("Filter rules by category")
                        .index(1),
                ),
        )
        .get_matches();

    // Handle subcommands
    match matches.subcommand() {
        ("scan", Some(scan_matches)) => {
            let path = scan_matches.value_of("path").unwrap();
            let recursive = scan_matches.is_present("recursive");
            let format = scan_matches.value_of("format").unwrap();
            let config_path = scan_matches.value_of("config");
            let ruleset = scan_matches.value_of("ruleset");
            
            run_scan(path, recursive, format, config_path, ruleset);
        }
        ("fix", Some(fix_matches)) => {
            let path = fix_matches.value_of("path").unwrap();
            let dry_run = fix_matches.is_present("dry-run");
            
            run_fix(path, dry_run);
        }
        ("rules", Some(rules_matches)) => {
            let category = rules_matches.value_of("category");
            
            list_rules(category);
        }
        _ => {
            println!("{}", matches.usage());
            process::exit(1);
        }
    }
}

fn run_scan(path: &str, recursive: bool, format: &str, config_path: Option<&str>, ruleset: Option<&str>) {
    info!("Starting security scan on {}", path);
    
    // Load configuration
    let config = match config_path {
        Some(path) => Config::from_file(path),
        None => Config::from_default_locations(),
    };
    
    // Create scanner with configuration
    let mut scanner = Scanner::new(config);
    
    // Apply ruleset if specified
    if let Some(rs) = ruleset {
        scanner.set_ruleset(rs);
    }
    
    // Run the scan
    let scan_path = Path::new(path);
    let result = if scan_path.is_file() {
        scanner.scan_file(scan_path)
    } else if scan_path.is_dir() {
        scanner.scan_directory(scan_path, recursive)
    } else {
        error!("Path does not exist: {}", path);
        process::exit(1);
    };
    
    // Format and output results
    let formatter: Box<dyn Formatter> = match format {
        "json" => Box::new(JsonFormatter::new()),
        "sarif" => Box::new(formatter::SarifFormatter::new()),
        _ => Box::new(ConsoleFormatter::new()),
    };
    
    formatter.output(&result);
    
    // Exit with error code if vulnerabilities found
    if result.has_vulnerabilities() {
        process::exit(2);
    }
}

fn run_fix(path: &str, dry_run: bool) {
    info!("Applying fixes to {}", path);
    
    let path = Path::new(path);
    if !path.exists() {
        error!("Path does not exist: {}", path.display());
        process::exit(1);
    }
    
    if !path.is_file() {
        error!("Fix can only be applied to individual files");
        process::exit(1);
    }
    
    // Load configuration
    let config = Config::from_default_locations();
    
    // Create scanner with configuration
    let scanner = Scanner::new(config);
    
    // Scan the file to find vulnerabilities
    let result = scanner.scan_file(path);
    
    // Apply or show fixes
    let fixer = scanner.create_fixer();
    if dry_run {
        fixer.show_fixes(path, &result);
    } else {
        match fixer.apply_fixes(path, &result) {
            Ok(count) => {
                println!("{} Applied {} fixes to {}", "SUCCESS:".green(), count, path.display());
            }
            Err(e) => {
                error!("Failed to apply fixes: {}", e);
                process::exit(1);
            }
        }
    }
}

fn list_rules(category: Option<&str>) {
    let rule_registry = rules::RuleRegistry::new();
    let rules = rule_registry.list_rules(category);
    
    println!("{} Available Security Rules", "Guardian".bright_blue());
    println!("{}", "=".repeat(50));
    
    for rule in rules {
        println!("{}: {}", rule.id.bright_yellow(), rule.name);
        println!("  Category: {}", rule.category);
        println!("  Severity: {}", severity_colored(&rule.severity));
        println!("  Description: {}", rule.description);
        println!();
    }
    
    println!("Total rules: {}", rules.len());
}

fn severity_colored(severity: &str) -> ColoredString {
    match severity.to_lowercase().as_str() {
        "critical" => severity.bright_red(),
        "high" => severity.red(),
        "medium" => severity.yellow(),
        "low" => severity.green(),
        "info" => severity.bright_blue(),
        _ => severity.normal(),
    }
}
