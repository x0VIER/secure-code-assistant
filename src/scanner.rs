use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use log::{debug, error, info, warn};
use rayon::prelude::*;
use walkdir::WalkDir;

use crate::analyzer::Analyzer;
use crate::config::Config;
use crate::parser::{Parser, ParserFactory};
use crate::rules::{Rule, RuleRegistry};
use crate::vulnerability::{ScanResult, Vulnerability};

pub struct Scanner {
    config: Config,
    rule_registry: RuleRegistry,
    parser_factory: ParserFactory,
    analyzers: HashMap<String, Box<dyn Analyzer + Send + Sync>>,
}

impl Scanner {
    pub fn new(config: Config) -> Self {
        let rule_registry = RuleRegistry::new();
        let parser_factory = ParserFactory::new();
        
        // Initialize analyzers for each supported language
        let mut analyzers = HashMap::new();
        for language in parser_factory.supported_languages() {
            analyzers.insert(
                language.clone(),
                Self::create_analyzer_for_language(&language),
            );
        }
        
        Scanner {
            config,
            rule_registry,
            parser_factory,
            analyzers,
        }
    }
    
    pub fn set_ruleset(&mut self, ruleset: &str) {
        self.rule_registry.load_ruleset(ruleset);
    }
    
    pub fn scan_file(&self, path: &Path) -> ScanResult {
        let start_time = Instant::now();
        info!("Scanning file: {}", path.display());
        
        let mut result = ScanResult::new();
        result.add_file(path);
        
        // Check if file should be ignored
        if self.should_ignore(path) {
            debug!("Ignoring file: {}", path.display());
            return result;
        }
        
        // Determine file language
        let language = match self.detect_language(path) {
            Some(lang) => lang,
            None => {
                debug!("Unsupported file type: {}", path.display());
                return result;
            }
        };
        
        // Read file content
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) => {
                error!("Failed to read file {}: {}", path.display(), e);
                return result;
            }
        };
        
        // Parse file
        let parser = self.parser_factory.create_parser(&language);
        let ast = match parser.parse(&content) {
            Ok(ast) => ast,
            Err(e) => {
                error!("Failed to parse file {}: {}", path.display(), e);
                return result;
            }
        };
        
        // Get analyzer for language
        let analyzer = match self.analyzers.get(&language) {
            Some(analyzer) => analyzer,
            None => {
                error!("No analyzer available for language: {}", language);
                return result;
            }
        };
        
        // Get rules for language
        let rules = self.rule_registry.get_rules_for_language(&language);
        
        // Analyze file
        let vulnerabilities = analyzer.analyze(path, &content, &ast, &rules);
        
        // Add vulnerabilities to result
        for vuln in vulnerabilities {
            result.add_vulnerability(vuln);
        }
        
        let duration = start_time.elapsed();
        info!(
            "Completed scanning file: {} ({} vulnerabilities found) in {:.2?}",
            path.display(),
            result.vulnerability_count(),
            duration
        );
        
        result
    }
    
    pub fn scan_directory(&self, path: &Path, recursive: bool) -> ScanResult {
        let start_time = Instant::now();
        info!("Scanning directory: {}", path.display());
        
        let mut result = ScanResult::new();
        
        // Collect files to scan
        let files = self.collect_files(path, recursive);
        info!("Found {} files to scan", files.len());
        
        // Use parallel iterator to scan files concurrently
        let results: Vec<ScanResult> = files
            .par_iter()
            .map(|file| self.scan_file(file))
            .collect();
        
        // Merge results
        for file_result in results {
            result.merge(file_result);
        }
        
        let duration = start_time.elapsed();
        info!(
            "Completed scanning directory: {} ({} vulnerabilities found in {} files) in {:.2?}",
            path.display(),
            result.vulnerability_count(),
            result.file_count(),
            duration
        );
        
        result
    }
    
    pub fn create_fixer(&self) -> crate::analyzer::Fixer {
        crate::analyzer::Fixer::new(&self.config)
    }
    
    fn collect_files(&self, path: &Path, recursive: bool) -> Vec<PathBuf> {
        let mut files = Vec::new();
        
        let walker = if recursive {
            WalkDir::new(path)
        } else {
            WalkDir::new(path).max_depth(1)
        };
        
        for entry in walker.into_iter().filter_map(|e| e.ok()) {
            let path = entry.path();
            
            if path.is_file() && !self.should_ignore(path) {
                if self.detect_language(path).is_some() {
                    files.push(path.to_path_buf());
                }
            }
        }
        
        files
    }
    
    fn should_ignore(&self, path: &Path) -> bool {
        // Check against ignore patterns from config
        for pattern in &self.config.ignore {
            if Self::path_matches_pattern(path, pattern) {
                return true;
            }
        }
        
        false
    }
    
    fn path_matches_pattern(path: &Path, pattern: &str) -> bool {
        let path_str = path.to_string_lossy();
        
        // Simple glob-like matching
        if pattern.ends_with('*') {
            let prefix = &pattern[..pattern.len() - 1];
            path_str.starts_with(prefix)
        } else {
            path_str.contains(pattern)
        }
    }
    
    fn detect_language(&self, path: &Path) -> Option<String> {
        // Try to detect language from file extension
        if let Some(extension) = path.extension() {
            let ext = extension.to_string_lossy().to_lowercase();
            
            match ext.as_str() {
                "js" | "jsx" | "ts" | "tsx" => Some("javascript".to_string()),
                "py" => Some("python".to_string()),
                "java" => Some("java".to_string()),
                "rb" => Some("ruby".to_string()),
                "go" => Some("go".to_string()),
                "rs" => Some("rust".to_string()),
                "php" => Some("php".to_string()),
                "c" | "cpp" | "cc" | "h" | "hpp" => Some("cpp".to_string()),
                "cs" => Some("csharp".to_string()),
                "swift" => Some("swift".to_string()),
                "kt" | "kts" => Some("kotlin".to_string()),
                "html" | "htm" => Some("html".to_string()),
                "xml" => Some("xml".to_string()),
                "json" => Some("json".to_string()),
                "yaml" | "yml" => Some("yaml".to_string()),
                "sql" => Some("sql".to_string()),
                "sh" | "bash" => Some("bash".to_string()),
                _ => None,
            }
        } else {
            None
        }
    }
    
    fn create_analyzer_for_language(language: &str) -> Box<dyn Analyzer + Send + Sync> {
        match language {
            "javascript" => Box::new(crate::analyzer::JavaScriptAnalyzer::new()),
            "python" => Box::new(crate::analyzer::PythonAnalyzer::new()),
            "java" => Box::new(crate::analyzer::JavaAnalyzer::new()),
            "ruby" => Box::new(crate::analyzer::RubyAnalyzer::new()),
            "go" => Box::new(crate::analyzer::GoAnalyzer::new()),
            "rust" => Box::new(crate::analyzer::RustAnalyzer::new()),
            "php" => Box::new(crate::analyzer::PhpAnalyzer::new()),
            "cpp" => Box::new(crate::analyzer::CppAnalyzer::new()),
            "csharp" => Box::new(crate::analyzer::CSharpAnalyzer::new()),
            "swift" => Box::new(crate::analyzer::SwiftAnalyzer::new()),
            "kotlin" => Box::new(crate::analyzer::KotlinAnalyzer::new()),
            "html" => Box::new(crate::analyzer::HtmlAnalyzer::new()),
            "xml" => Box::new(crate::analyzer::XmlAnalyzer::new()),
            "json" => Box::new(crate::analyzer::JsonAnalyzer::new()),
            "yaml" => Box::new(crate::analyzer::YamlAnalyzer::new()),
            "sql" => Box::new(crate::analyzer::SqlAnalyzer::new()),
            "bash" => Box::new(crate::analyzer::BashAnalyzer::new()),
            _ => Box::new(crate::analyzer::GenericAnalyzer::new()),
        }
    }
}
