//! Secret input helpers reading from stdin, environment variables, OS keyring, or TTY prompts.
//!
//! All secret values are wrapped immediately in [`Zeroizing<String>`] and never
//! passed on command-line arguments.

use std::io::{self, BufRead};

use zeroize::Zeroizing;

use crate::error::RotateError;

/// Source specification for a secret value.
#[derive(Debug, Clone)]
pub enum SecretSource<'a> {
    Stdin,
    Env(&'a str),
    Keyring,
    Prompt(&'static str),
}

/// Stateful reader ensuring stdin is consumed at most once per invocation.
#[derive(Debug)]
pub struct SecretInputReader {
    stdin_consumed: bool,
    non_interactive: bool,
}

impl SecretInputReader {
    /// Creates a new `SecretInputReader`.
    pub fn new(non_interactive: bool) -> Self {
        Self {
            stdin_consumed: false,
            non_interactive,
        }
    }

    /// Reads one secret line from stdin, trimming trailing `\r\n` or `\n`.
    pub fn read_stdin_secret(&mut self, label: &str) -> Result<Zeroizing<String>, RotateError> {
        if self.stdin_consumed {
            return Err(RotateError::Usage(format!(
                "Cannot read {label} from stdin: stdin was already consumed for another secret"
            )));
        }
        self.stdin_consumed = true;
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        let mut line = Zeroizing::new(String::new());
        handle.read_line(&mut line)?;
        trim_trailing_newlines(&mut line);
        if line.is_empty() {
            return Err(RotateError::MissingInput(format!(
                "Empty stdin input provided for {label}"
            )));
        }
        Ok(line)
    }

    /// Reads a secret from the named environment variable.
    pub fn read_env_secret(&self, var_name: &str, label: &str) -> Result<Zeroizing<String>, RotateError> {
        let val = std::env::var(var_name).map_err(|_| {
            RotateError::MissingInput(format!(
                "Environment variable '{var_name}' is not set or invalid UTF-8 for {label}"
            ))
        })?;
        let val = Zeroizing::new(val);
        if val.is_empty() {
            return Err(RotateError::MissingInput(format!(
                "Environment variable '{var_name}' is empty for {label}"
            )));
        }
        Ok(val)
    }

    /// Prompts interactively for a secret via `rpassword::prompt_password`.
    pub fn prompt_secret(&self, prompt: &str) -> Result<Zeroizing<String>, RotateError> {
        if self.non_interactive {
            return Err(RotateError::MissingInput(format!(
                "Missing required input ({prompt}); provide via stdin/env/keyring or omit --non-interactive"
            )));
        }
        let val = rpassword::prompt_password(format!("{prompt}: "))?;
        let val = Zeroizing::new(val);
        if val.is_empty() {
            return Err(RotateError::MissingInput(format!(
                "Empty input provided for {prompt}"
            )));
        }
        Ok(val)
    }

    /// Resolves an optional secret specified by `(stdin, env_var)`.
    ///
    /// Returns `Ok(None)` when neither flag is set and `prompt_if_missing` is `None`.
    pub fn resolve_optional(
        &mut self,
        from_stdin: bool,
        env_var: Option<&str>,
        label: &str,
        prompt_if_missing: Option<&str>,
    ) -> Result<Option<Zeroizing<String>>, RotateError> {
        if from_stdin {
            return Ok(Some(self.read_stdin_secret(label)?));
        }
        if let Some(var) = env_var {
            return Ok(Some(self.read_env_secret(var, label)?));
        }
        if let Some(prompt) = prompt_if_missing {
            return Ok(Some(self.prompt_secret(prompt)?));
        }
        Ok(None)
    }
}

/// Trims trailing `\r` and `\n` characters in place without reallocating.
pub fn trim_trailing_newlines(s: &mut Zeroizing<String>) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trim_trailing_newlines() {
        let mut s = Zeroizing::new("secret123\r\n".to_string());
        trim_trailing_newlines(&mut s);
        assert_eq!(s.as_str(), "secret123");

        let mut s2 = Zeroizing::new("abc\n".to_string());
        trim_trailing_newlines(&mut s2);
        assert_eq!(s2.as_str(), "abc");
    }

    #[test]
    fn test_prompt_refused_in_non_interactive_mode() {
        let reader = SecretInputReader::new(true);
        let err = reader.prompt_secret("PIV PIN").unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
