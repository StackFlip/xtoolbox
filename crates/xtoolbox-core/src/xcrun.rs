//! Arguments of Apple's `xcrun`, for the `xcrun` Shim on Linux (`man xcrun` is the specification).
//!
//! On macOS `xcrun` belongs to Apple and gets no Shim.

/// Exit status of `xcrun` for a tool that exists nowhere.
pub const EXIT_TOOL_NOT_FOUND: u8 = 72;

/// What one `xcrun` call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XcrunRequest {
    /// `xcrun --help`, or no arguments.
    Help,
    /// `xcrun --version`.
    Version,
    /// `xcrun --kill-cache` alone. There is no cache, so nothing has to happen.
    KillCache,
    /// `xcrun --find <tool>`: print the path of the tool.
    Find(String),
    /// `xcrun [--run] <tool> [arguments]`.
    Run {
        /// Name of the tool.
        tool: String,
        /// Arguments for the tool, unchanged.
        args: Vec<String>,
    },
    /// `xcrun --show-sdk-path` and its relatives, with the option as given.
    ShowSdk(String),
}

/// Parses the arguments after `xcrun`.
///
/// Options end at the name of the tool: everything after it belongs to the tool.
///
/// # Errors
///
/// Returns the message for the user when an option is unknown or lacks its value.
pub fn parse_xcrun_args(args: &[String]) -> Result<XcrunRequest, String> {
    let mut find = false;
    let mut kill_cache = false;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        // Apple's tools accept one or two dashes before a long option.
        let name = match arg.strip_prefix('-') {
            None => {
                return Ok(if find {
                    XcrunRequest::Find(arg.clone())
                } else {
                    XcrunRequest::Run {
                        tool: arg.clone(),
                        args: rest.cloned().collect(),
                    }
                });
            }
            Some(short) => short.strip_prefix('-').unwrap_or(short),
        };
        match name {
            "h" | "help" => return Ok(XcrunRequest::Help),
            "version" => return Ok(XcrunRequest::Version),
            "f" | "find" => find = true,
            "r" | "run" => find = false,
            "k" | "kill-cache" => kill_cache = true,
            "v" | "verbose" | "l" | "log" | "n" | "no-cache" => {}
            "sdk" | "toolchain" => {
                rest.next()
                    .ok_or_else(|| format!("missing argument for option '{arg}'"))?;
            }
            _ if name.starts_with("show-") => return Ok(XcrunRequest::ShowSdk(arg.clone())),
            _ => return Err(format!("unknown option '{arg}'")),
        }
    }
    if find {
        return Err(String::from("missing name of the utility to find"));
    }
    Ok(if kill_cache {
        XcrunRequest::KillCache
    } else {
        XcrunRequest::Help
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<XcrunRequest, String> {
        let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        parse_xcrun_args(&args)
    }

    fn run(tool: &str, args: &[&str]) -> XcrunRequest {
        XcrunRequest::Run {
            tool: tool.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }

    #[test]
    fn everything_after_the_tool_belongs_to_the_tool() {
        let list = run("simctl", &["list", "devices", "--json"]);
        assert_eq!(parse("simctl list devices --json"), Ok(list.clone()));
        assert_eq!(
            parse("--sdk iphonesimulator simctl list devices --json"),
            Ok(list.clone())
        );
        assert_eq!(
            parse("-sdk iphoneos -v --run simctl list devices --json"),
            Ok(list)
        );
        assert_eq!(
            parse("simctl --find --sdk"),
            Ok(run("simctl", &["--find", "--sdk"]))
        );
        assert_eq!(
            parse("-n -l --toolchain swift swift build"),
            Ok(run("swift", &["build"]))
        );
    }

    #[test]
    fn questions_are_told_apart_from_runs() {
        for line in ["--find simctl", "-f simctl", "--sdk iphoneos -find simctl"] {
            assert_eq!(
                parse(line),
                Ok(XcrunRequest::Find("simctl".to_owned())),
                "{line}"
            );
        }
        assert_eq!(parse(""), Ok(XcrunRequest::Help));
        assert_eq!(parse("-h simctl"), Ok(XcrunRequest::Help));
        assert_eq!(parse("--version"), Ok(XcrunRequest::Version));
        assert_eq!(parse("--kill-cache"), Ok(XcrunRequest::KillCache));
        assert_eq!(parse("-k simctl help"), Ok(run("simctl", &["help"])));
        assert_eq!(
            parse("--sdk iphoneos --show-sdk-path"),
            Ok(XcrunRequest::ShowSdk("--show-sdk-path".to_owned()))
        );
    }

    #[test]
    fn incomplete_and_unknown_options_are_refused() {
        for line in ["--sdk", "--toolchain", "--find", "--bogus simctl", "-x"] {
            assert!(parse(line).is_err(), "{line}");
        }
    }
}
