//! Declarative typed command and schema table driving CLI JSON, UNIX socket RPC,
//! local stdio MCP, and the loopback browser hub / HTTP MCP (Stage 4.3).
//!
//! Aligned with `xsim` Stages G and I so every automation client, CLI flag, and
//! GUI surface discovers identical names, schemas, and safety annotations from
//! [`COMMAND_TABLE`].

use serde::{Deserialize, Serialize, Serializer};

/// Decode typed offline command inputs with the same XML and binary plist codec as the catalog.
pub use plist::from_bytes as decode_plist;

/// Version number of the exported unified command schema payload.
pub const COMMAND_SCHEMA_VERSION: u32 = 1;

/// Logical functional domain of a command inside [`COMMAND_TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandCategory {
    /// Core toolbox status, diagnostics, schema discovery, and daemon control.
    Toolbox,
    /// Container engine and `PolicyKit` host onboarding actions.
    Onboarding,
    /// Managed component inventory and offline rollback planning.
    Components,
    /// Content-addressed Apple Artifact Store inspection.
    Apple,
    /// Simulator device, runtime, app, environment, and keychain operations.
    Simulator,
    /// Multi-device simulator pool status and lease lifecycle.
    Pool,
}

impl CommandCategory {
    /// Returns the canonical lowercase category name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Toolbox => "toolbox",
            Self::Onboarding => "onboarding",
            Self::Components => "components",
            Self::Apple => "apple",
            Self::Simulator => "simulator",
            Self::Pool => "pool",
        }
    }

    /// Parses a canonical category identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "toolbox" => Some(Self::Toolbox),
            "onboarding" => Some(Self::Onboarding),
            "components" => Some(Self::Components),
            "apple" => Some(Self::Apple),
            "simulator" => Some(Self::Simulator),
            "pool" => Some(Self::Pool),
            _ => None,
        }
    }
}

/// JSON Schema primitive or container type for a typed parameter or result field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaFieldType {
    /// UTF-8 JSON string.
    String,
    /// JSON boolean (`true` or `false`).
    Boolean,
    /// JSON integer.
    Integer,
    /// Nested JSON object.
    Object,
    /// JSON array.
    Array,
    /// JSON array restricted to UTF-8 strings.
    StringArray,
}

impl SchemaFieldType {
    /// Returns the JSON Schema `"type"` keyword string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Object => "object",
            Self::Array | Self::StringArray => "array",
        }
    }
}

/// Typed property descriptor inside a JSON Schema `"object"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaProperty {
    /// Property key name.
    pub name: &'static str,
    /// JSON Schema primitive or container type.
    pub field_type: SchemaFieldType,
    /// Concise human- and agent-readable description.
    pub description: &'static str,
    /// Whether this property is listed in `"required"`.
    pub required: bool,
    /// Optional closed set of accepted string literals.
    pub enum_values: &'static [&'static str],
}

/// Typed JSON Schema `"object"` specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaObject {
    /// Concise object description.
    pub description: &'static str,
    /// Named fields of the object.
    pub properties: &'static [SchemaProperty],
    /// Whether unlisted keys are permitted.
    pub additional_properties: bool,
}

impl SchemaObject {
    /// Converts this schema object into a standard JSON Schema [`serde_json::Value`].
    #[must_use]
    pub fn to_json_value(self) -> serde_json::Value {
        let mut props = serde_json::Map::new();
        let mut required = Vec::new();
        for prop in self.properties {
            let mut field_obj = serde_json::Map::new();
            field_obj.insert(
                String::from("type"),
                serde_json::Value::String(prop.field_type.as_str().to_owned()),
            );
            field_obj.insert(
                String::from("description"),
                serde_json::Value::String(prop.description.to_owned()),
            );
            if prop.field_type == SchemaFieldType::StringArray {
                field_obj.insert(String::from("items"), serde_json::json!({"type":"string"}));
            }
            if !prop.enum_values.is_empty() {
                let enums = prop
                    .enum_values
                    .iter()
                    .map(|val| serde_json::Value::String((*val).to_owned()))
                    .collect();
                field_obj.insert(String::from("enum"), serde_json::Value::Array(enums));
            }
            props.insert(prop.name.to_owned(), serde_json::Value::Object(field_obj));
            if prop.required {
                required.push(serde_json::Value::String(prop.name.to_owned()));
            }
        }

        let mut root = serde_json::Map::new();
        root.insert(
            String::from("type"),
            serde_json::Value::String(String::from("object")),
        );
        root.insert(
            String::from("description"),
            serde_json::Value::String(self.description.to_owned()),
        );
        root.insert(String::from("properties"), serde_json::Value::Object(props));
        if !required.is_empty() {
            root.insert(String::from("required"), serde_json::Value::Array(required));
        }
        root.insert(
            String::from("additionalProperties"),
            serde_json::Value::Bool(self.additional_properties),
        );
        serde_json::Value::Object(root)
    }
}

impl Serialize for SchemaObject {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

/// Typed JSON Schema specification for command return payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnSchema {
    /// Structured JSON object response.
    Object(SchemaObject),
    /// Top-level JSON array response.
    Array {
        /// Description of the returned array.
        description: &'static str,
        /// Description of each array element object.
        item_description: &'static str,
    },
}

impl ReturnSchema {
    /// Converts this return schema into a JSON Schema [`serde_json::Value`].
    #[must_use]
    pub fn to_json_value(self) -> serde_json::Value {
        match self {
            Self::Object(obj) => obj.to_json_value(),
            Self::Array {
                description,
                item_description,
            } => serde_json::json!({
                "type": "array",
                "description": description,
                "items": {
                    "type": "object",
                    "description": item_description
                }
            }),
        }
    }
}

impl Serialize for ReturnSchema {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_json_value().serialize(serializer)
    }
}

/// Unified command descriptor shared across CLI JSON, RPC, stdio MCP, and Browser Hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CommandDescriptor {
    /// Canonical dot-delimited command identifier (for example `sim.boot`).
    pub id: &'static str,
    /// Canonical `xtoolbox` CLI invocation string.
    pub cli_command: &'static str,
    /// Line-delimited JSON RPC method name on `STATE/rpc.sock` and `/api/rpc`.
    pub rpc_method: &'static str,
    /// Model Context Protocol tool name (`[a-z0-9_]` safe).
    pub mcp_tool: &'static str,
    /// Functional domain category.
    pub category: CommandCategory,
    /// Concise single-sentence summary of what the command does.
    pub summary: &'static str,
    /// `true` when the command does not mutate local or simulator state.
    pub read_only: bool,
    /// `true` when the command terminates processes, alters keychains/pairs, or stops the daemon.
    pub destructive: bool,
    /// JSON Schema object describing accepted input parameters.
    pub params_schema: SchemaObject,
    /// JSON Schema describing the returned payload.
    pub returns_schema: ReturnSchema,
}

/// Output projection format accepted by `xtoolbox schema --format ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchemaFormat {
    /// CLI-centric projection (`id`, `cli_command`, `category`, `summary`, `read_only`, `destructive`).
    Cli,
    /// RPC-centric projection (`id`, `rpc_method`, `params_schema`, `returns_schema`).
    Rpc,
    /// MCP tool projection matching `tools/list` (`name`, `description`, `inputSchema`, `annotations`).
    Mcp,
    /// Full unified descriptor projection.
    #[default]
    All,
}

impl SchemaFormat {
    /// Returns the canonical lowercase format name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Rpc => "rpc",
            Self::Mcp => "mcp",
            Self::All => "all",
        }
    }

    /// Parses a schema output format flag value (`cli`, `rpc`, `mcp`, or `all`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cli" => Some(Self::Cli),
            "rpc" => Some(Self::Rpc),
            "mcp" => Some(Self::Mcp),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

const fn req_str(name: &'static str, description: &'static str) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::String,
        description,
        required: true,
        enum_values: &[],
    }
}

const fn opt_str(name: &'static str, description: &'static str) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::String,
        description,
        required: false,
        enum_values: &[],
    }
}

const fn req_enum(
    name: &'static str,
    description: &'static str,
    enum_values: &'static [&'static str],
) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::String,
        description,
        required: true,
        enum_values,
    }
}

const fn opt_enum(
    name: &'static str,
    description: &'static str,
    enum_values: &'static [&'static str],
) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::String,
        description,
        required: false,
        enum_values,
    }
}

const fn opt_bool(name: &'static str, description: &'static str) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::Boolean,
        description,
        required: false,
        enum_values: &[],
    }
}

const fn req_bool(name: &'static str, description: &'static str) -> SchemaProperty {
    SchemaProperty {
        required: true,
        ..opt_bool(name, description)
    }
}

const fn opt_int(name: &'static str, description: &'static str) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type: SchemaFieldType::Integer,
        description,
        required: false,
        enum_values: &[],
    }
}

const fn empty_params(description: &'static str) -> SchemaObject {
    SchemaObject {
        description,
        properties: &[],
        additional_properties: false,
    }
}

const fn strict_params(
    description: &'static str,
    properties: &'static [SchemaProperty],
) -> SchemaObject {
    SchemaObject {
        description,
        properties,
        additional_properties: false,
    }
}

const fn open_return(
    description: &'static str,
    properties: &'static [SchemaProperty],
) -> ReturnSchema {
    ReturnSchema::Object(SchemaObject {
        description,
        properties,
        additional_properties: true,
    })
}

const ENGINE_VALUES: &[&str] = &["podman", "docker"];
const CATEGORY_VALUES: &[&str] = &[
    "toolbox",
    "onboarding",
    "components",
    "apple",
    "simulator",
    "pool",
];
const FORMAT_VALUES: &[&str] = &["cli", "rpc", "mcp", "all"];
const COMPONENT_VALUES: &[&str] = &["xtoolbox", "xtool", "swift", "xsim", "xdev"];
const KEYCHAIN_ACTION_VALUES: &[&str] = &["add-root-cert", "add-cert", "reset"];

const SCHEMA_LIST_PARAMS: &[SchemaProperty] = &[
    opt_enum(
        "category",
        "Optional command category filter.",
        CATEGORY_VALUES,
    ),
    opt_enum(
        "format",
        "Optional projection format (cli, rpc, mcp, or all).",
        FORMAT_VALUES,
    ),
];
pub(crate) const SETUP_PLAN_PARAMS: &[SchemaProperty] = &[
    opt_str("xcode_version", "Dotted numeric Xcode version."),
    opt_str(
        "ios_runtime",
        "iOS Simulator version or release family such as 27.x.",
    ),
    opt_enum(
        "engine",
        "Container engine to plan for without saving it.",
        ENGINE_VALUES,
    ),
    opt_bool(
        "allow_unverified",
        "Allow unknown versions while enforcing hard host constraints.",
    ),
];

const fn result_field(
    name: &'static str,
    field_type: SchemaFieldType,
    description: &'static str,
    required: bool,
) -> SchemaProperty {
    SchemaProperty {
        name,
        field_type,
        description,
        required,
        enum_values: &[],
    }
}

const SETUP_PLAN_FIELDS: &[SchemaProperty] = &[
    result_field(
        "ok",
        SchemaFieldType::Boolean,
        "Whether planning succeeded.",
        true,
    ),
    result_field(
        "dry_run",
        SchemaFieldType::Boolean,
        "Always true for a setup plan.",
        true,
    ),
    req_str("os", "Host operating system."),
    req_str("arch", "Host CPU architecture."),
    result_field(
        "matrix_sequence",
        SchemaFieldType::Integer,
        "Compatibility matrix sequence.",
        true,
    ),
    result_field(
        "planned_steps",
        SchemaFieldType::Array,
        "Ordered setup actions as strings.",
        true,
    ),
    result_field(
        "macos_host",
        SchemaFieldType::Object,
        "Read-only macOS host snapshot.",
        false,
    ),
    result_field(
        "macos_plan",
        SchemaFieldType::Object,
        "Resolved macOS provisioning plan.",
        false,
    ),
    result_field(
        "macos_error",
        SchemaFieldType::Object,
        "Compatibility error and remediation.",
        false,
    ),
];

const ENGINE_SET_PARAMS: &[SchemaProperty] = &[req_enum(
    "engine",
    "Container engine to persist in CONFIG/config.toml.",
    ENGINE_VALUES,
)];
const POLICYKIT_PLAN_PARAMS: &[SchemaProperty] = &[opt_str(
    "polkit_action",
    "Optional PolicyKit action ID (must equal dev.stackflip.xsim.install-engine).",
)];
const COMPONENT: SchemaProperty = req_enum(
    "component",
    "Managed component identifier.",
    COMPONENT_VALUES,
);
const DEVICE: SchemaProperty = req_str("device", "Target simulator device.");
const VERSION: SchemaProperty = opt_str("version", "Requested component version.");
const SIM_DEVICES_PARAMS: &[SchemaProperty] = &[opt_bool(
    "available_only",
    "Restrict returned simulator devices to available entries.",
)];
const SIM_BOOT_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID or name."),
    opt_bool("fresh", "Force a cold boot bypassing standby snapshots."),
];
const SIM_STANDBY_PARAMS: &[SchemaProperty] =
    &[req_str("device", "Simulator device UDID or name.")];
const SIM_SHUTDOWN_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID, name, or 'booted'."),
    opt_bool("standby", "Capture standby snapshot while shutting down."),
];
const SIM_TERMINATE_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID, name, or 'booted'."),
    req_str("bundle_id", "Target application CFBundleIdentifier."),
];
const SIM_OPENURL_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID, name, or 'booted'."),
    req_str("url", "URL to open inside the simulator."),
];
const SIM_CLONE_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Source simulator device UDID or name."),
    req_str("new_name", "Display name for the cloned simulator device."),
];
const SIM_PAIR_PARAMS: &[SchemaProperty] = &[
    req_str("watch_device", "watchOS simulator device UDID or name."),
    req_str(
        "phone_device",
        "Companion iOS simulator device UDID or name.",
    ),
];
const SIM_UNPAIR_PARAMS: &[SchemaProperty] = &[req_str(
    "pair_udid",
    "Simulator pair UDID returned by simctl list pairs or sim.pair.",
)];
const SIM_LISTAPPS_PARAMS: &[SchemaProperty] = &[req_str(
    "device",
    "Simulator device UDID, name, or 'booted'.",
)];
const SIM_GETENV_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID, name, or 'booted'."),
    req_str(
        "variable",
        "Environment variable name inside the simulator.",
    ),
];
const SIM_KEYCHAIN_PARAMS: &[SchemaProperty] = &[
    req_str("device", "Simulator device UDID, name, or 'booted'."),
    req_enum(
        "action",
        "Keychain operation (add-root-cert, add-cert, or reset).",
        KEYCHAIN_ACTION_VALUES,
    ),
    opt_str(
        "cert_path",
        "Path to a public certificate file (required for add-root-cert and add-cert).",
    ),
];
const POOL_STATUS_PARAMS: &[SchemaProperty] =
    &[opt_str("pool", "Optional simulator pool identifier.")];
const POOL_LEASE_PARAMS: &[SchemaProperty] = &[
    req_str("owner", "Caller or CI job identifier owning the lease."),
    opt_str("pool", "Optional simulator pool identifier."),
    opt_str("device_type", "Optional CoreSimulator device type filter."),
    opt_str(
        "runtime",
        "Optional simulator runtime version or identifier.",
    ),
    opt_int("ttl_secs", "Optional lease TTL in seconds (1..=86400)."),
];
const POOL_RELEASE_PARAMS: &[SchemaProperty] = &[req_str(
    "lease_id",
    "Active lease identifier returned by sim.pool.lease.",
)];

/// Canonical declarative table of all `xtoolbox` CLI/RPC/MCP/Hub commands.
pub const COMMAND_TABLE: &[CommandDescriptor] = &[
    CommandDescriptor {
        id: "ping",
        cli_command: "xtoolbox rpc ping --json",
        rpc_method: "ping",
        mcp_tool: "xtoolbox_ping",
        category: CommandCategory::Toolbox,
        summary: "Verify RPC daemon liveness and protocol version.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Daemon liveness payload.",
            &[
                SchemaProperty {
                    name: "pong",
                    field_type: SchemaFieldType::Boolean,
                    description: "Always true on healthy response.",
                    required: true,
                    enum_values: &[],
                },
                SchemaProperty {
                    name: "protocol",
                    field_type: SchemaFieldType::Integer,
                    description: "RPC wire protocol version.",
                    required: true,
                    enum_values: &[],
                },
                req_str("product", "Product identifier ('xtoolbox')."),
                req_str("version", "Compiled xtoolbox version."),
            ],
        ),
    },
    CommandDescriptor {
        id: "schema.list",
        cli_command: "xtoolbox schema --json",
        rpc_method: "schema.list",
        mcp_tool: "xtoolbox_schema_list",
        category: CommandCategory::Toolbox,
        summary: "Return the unified typed command schema across CLI, RPC, MCP, and Hub.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Optional category and format filters.", SCHEMA_LIST_PARAMS),
        returns_schema: open_return(
            "Schema catalog payload.",
            &[
                SchemaProperty {
                    name: "schema_version",
                    field_type: SchemaFieldType::Integer,
                    description: "Schema table version.",
                    required: true,
                    enum_values: &[],
                },
                SchemaProperty {
                    name: "count",
                    field_type: SchemaFieldType::Integer,
                    description: "Number of returned command descriptors.",
                    required: true,
                    enum_values: &[],
                },
                SchemaProperty {
                    name: "commands",
                    field_type: SchemaFieldType::Array,
                    description: "Matching command descriptor objects.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "status",
        cli_command: "xtoolbox status --json",
        rpc_method: "status",
        mcp_tool: "xtoolbox_status",
        category: CommandCategory::Toolbox,
        summary: "Inspect active component versions, release channel, engine preference, and directories.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Toolbox status snapshot.",
            &[
                req_str("version", "Running xtoolbox version."),
                req_str("channel", "Effective release channel."),
                SchemaProperty {
                    name: "bare_shims",
                    field_type: SchemaFieldType::Boolean,
                    description: "Whether bare PATH shims are enabled.",
                    required: true,
                    enum_values: &[],
                },
                SchemaProperty {
                    name: "components",
                    field_type: SchemaFieldType::Array,
                    description: "Component store inventory records.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "doctor",
        cli_command: "xtoolbox doctor --json",
        rpc_method: "doctor",
        mcp_tool: "xtoolbox_doctor",
        category: CommandCategory::Toolbox,
        summary: "Run fast host, disk-space, FUSE, container engine, and runtime diagnostics.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Doctor diagnostic report.",
            &[
                SchemaProperty {
                    name: "ok",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when no check reported fail.",
                    required: true,
                    enum_values: &[],
                },
                req_str("os", "Host operating system."),
                req_str("arch", "Host CPU architecture."),
                SchemaProperty {
                    name: "checks",
                    field_type: SchemaFieldType::Array,
                    description: "Ordered list of diagnostic checks.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "runtimes.list",
        cli_command: "xtoolbox rpc runtimes.list --json",
        rpc_method: "runtimes.list",
        mcp_tool: "xtoolbox_runtimes_list",
        category: CommandCategory::Simulator,
        summary: "Discover prepared iOS simulator runtimes under DATA/runtimes.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: ReturnSchema::Array {
            description: "Prepared iOS simulator runtime records.",
            item_description: "PreparedRuntimeInfo record.",
        },
    },
    CommandDescriptor {
        id: "setup.plan",
        cli_command: "xtoolbox setup --dry-run --json",
        rpc_method: "setup.plan",
        mcp_tool: "xtoolbox_setup_plan",
        category: CommandCategory::Onboarding,
        summary: "Plan setup offline without installing components or changing configuration.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Optional setup constraints.", SETUP_PLAN_PARAMS),
        returns_schema: open_return("Read-only setup plan.", SETUP_PLAN_FIELDS),
    },
    CommandDescriptor {
        id: "engine.plan",
        cli_command: "xtoolbox rpc engine.plan --json",
        rpc_method: "engine.plan",
        mcp_tool: "xtoolbox_engine_plan",
        category: CommandCategory::Onboarding,
        summary: "Compute the Linux distro-aware sudo/PolicyKit container engine install plan.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Engine installation plan for the host Linux distribution.",
            &[
                req_str("distro_family", "Detected Linux distro family."),
                req_str("package_manager", "Target package manager name."),
                req_str("polkit_action", "PolicyKit action ID."),
                SchemaProperty {
                    name: "gpui_pkexec_argv",
                    field_type: SchemaFieldType::Array,
                    description: "Validated pkexec argument vector.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "engine.set",
        cli_command: "xtoolbox setup --engine <engine> --json",
        rpc_method: "engine.set",
        mcp_tool: "xtoolbox_engine_set",
        category: CommandCategory::Onboarding,
        summary: "Persist the preferred OCI container engine ('podman' or 'docker') in config.toml.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Container engine selection.", ENGINE_SET_PARAMS),
        returns_schema: open_return(
            "Updated container engine configuration.",
            &[req_str(
                "container_engine",
                "Persisted container engine name.",
            )],
        ),
    },
    CommandDescriptor {
        id: "policykit.plan",
        cli_command: "xtoolbox rpc policykit.plan --json",
        rpc_method: "policykit.plan",
        mcp_tool: "xtoolbox_policykit_plan",
        category: CommandCategory::Onboarding,
        summary: "Build and validate the 1-click PolicyKit pkexec plan for dev.stackflip.xsim.install-engine.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Optional PolicyKit action verification parameter.",
            POLICYKIT_PLAN_PARAMS,
        ),
        returns_schema: open_return(
            "Validated PolicyKit pkexec execution plan.",
            &[
                req_str("polkit_action", "Canonical PolicyKit action identifier."),
                req_str("distro_family", "Detected Linux distribution family."),
                req_str("package_manager", "Distro package manager binary."),
                SchemaProperty {
                    name: "pkexec_argv",
                    field_type: SchemaFieldType::Array,
                    description: "Non-shell pkexec argument vector.",
                    required: true,
                    enum_values: &[],
                },
                SchemaProperty {
                    name: "supported",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when an automated pkexec argv is available.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "components.list",
        cli_command: "xtoolbox rpc components.list --json",
        rpc_method: "components.list",
        mcp_tool: "xtoolbox_components_list",
        category: CommandCategory::Components,
        summary: "List managed components with active, previous, installed, and pin metadata.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Managed component inventory.",
            &[
                req_str("channel", "Effective release channel."),
                SchemaProperty {
                    name: "components",
                    field_type: SchemaFieldType::Array,
                    description: "Per-component status, pin, and rollback availability.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "components.rollback_plan",
        cli_command: "xtoolbox rollback <component> --json",
        rpc_method: "components.rollback_plan",
        mcp_tool: "xtoolbox_components_rollback_plan",
        category: CommandCategory::Components,
        summary: "Inspect whether an offline rollback target in previous.json is staged and ready.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Target component to inspect.", &[COMPONENT]),
        returns_schema: open_return(
            "Non-mutating component rollback readiness plan.",
            &[
                req_str("component", "Managed component identifier."),
                SchemaProperty {
                    name: "can_rollback",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when previous.json points to a staged install.",
                    required: true,
                    enum_values: &[],
                },
                req_str("cli_command", "Exact offline rollback CLI invocation."),
            ],
        ),
    },
    CommandDescriptor {
        id: "apple.list",
        cli_command: "xtoolbox apple list --json",
        rpc_method: "apple.list",
        mcp_tool: "xtoolbox_apple_list",
        category: CommandCategory::Apple,
        summary: "List verified artifacts and references in the content-addressed Apple Artifact Store.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: ReturnSchema::Array {
            description: "Stored AppleArtifactRecord entries.",
            item_description: "AppleArtifactRecord metadata object.",
        },
    },
    CommandDescriptor {
        id: "sim.devices",
        cli_command: "xtoolbox simctl list devices --json",
        rpc_method: "sim.devices",
        mcp_tool: "xtoolbox_sim_devices",
        category: CommandCategory::Simulator,
        summary: "List simulator devices via managed simctl in Apple list --json format.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Optional availability filter.", SIM_DEVICES_PARAMS),
        returns_schema: open_return(
            "Apple simctl list devices --json payload.",
            &[SchemaProperty {
                name: "devices",
                field_type: SchemaFieldType::Object,
                description: "Map from runtime identifier to device list.",
                required: true,
                enum_values: &[],
            }],
        ),
    },
    CommandDescriptor {
        id: "sim.runtimes",
        cli_command: "xtoolbox simctl list runtimes --json",
        rpc_method: "sim.runtimes",
        mcp_tool: "xtoolbox_sim_runtimes",
        category: CommandCategory::Simulator,
        summary: "List simulator runtimes via managed simctl in Apple list --json format.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Apple simctl list runtimes --json payload.",
            &[SchemaProperty {
                name: "runtimes",
                field_type: SchemaFieldType::Array,
                description: "Available simulator runtime entries.",
                required: true,
                enum_values: &[],
            }],
        ),
    },
    CommandDescriptor {
        id: "sim.list_devicetypes",
        cli_command: "xtoolbox simctl list devicetypes --json",
        rpc_method: "sim.list_devicetypes",
        mcp_tool: "xtoolbox_sim_list_devicetypes",
        category: CommandCategory::Simulator,
        summary: "List simulator device types and identifiers for sim.create.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Apple simctl list devicetypes --json payload.",
            &[SchemaProperty {
                name: "devicetypes",
                field_type: SchemaFieldType::Array,
                description: "Available simulator device types.",
                required: true,
                enum_values: &[],
            }],
        ),
    },
    CommandDescriptor {
        id: "sim.boot",
        cli_command: "xtoolbox simctl boot <device>",
        rpc_method: "sim.boot",
        mcp_tool: "xtoolbox_sim_boot",
        category: CommandCategory::Simulator,
        summary: "Boot a simulator device via managed simctl.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Device selector and optional fresh-boot flag.",
            SIM_BOOT_PARAMS,
        ),
        returns_schema: open_return(
            "Boot confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                SchemaProperty {
                    name: "booted",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when boot succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.standby",
        cli_command: "xtoolbox simctl standby <device>",
        rpc_method: "sim.standby",
        mcp_tool: "xtoolbox_sim_standby",
        category: CommandCategory::Simulator,
        summary: "Freeze a booted simulator into warm standby.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Simulator device selector.", SIM_STANDBY_PARAMS),
        returns_schema: open_return(
            "Standby confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                req_bool("standby", "True when the device entered warm standby."),
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.prewarm",
        cli_command: "xtoolbox simctl prewarm <device>",
        rpc_method: "sim.prewarm",
        mcp_tool: "xtoolbox_sim_prewarm",
        category: CommandCategory::Simulator,
        summary: "Boot and freeze a simulator directly into warm standby.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Simulator device selector.", SIM_STANDBY_PARAMS),
        returns_schema: open_return(
            "Prewarm confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                req_bool("prewarmed", "True when prewarming succeeded."),
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.shutdown",
        cli_command: "xtoolbox simctl shutdown <device>",
        rpc_method: "sim.shutdown",
        mcp_tool: "xtoolbox_sim_shutdown",
        category: CommandCategory::Simulator,
        summary: "Shut down a booted simulator device (optionally saving standby state).",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Device selector and optional standby flag.",
            SIM_SHUTDOWN_PARAMS,
        ),
        returns_schema: open_return(
            "Shutdown confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                SchemaProperty {
                    name: "shutdown",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when shutdown succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.terminate",
        cli_command: "xtoolbox simctl terminate <device> <bundle_id>",
        rpc_method: "sim.terminate",
        mcp_tool: "xtoolbox_sim_terminate",
        category: CommandCategory::Simulator,
        summary: "Terminate a running app by bundle identifier inside a simulator device.",
        read_only: false,
        destructive: true,
        params_schema: strict_params("Device selector and app bundle ID.", SIM_TERMINATE_PARAMS),
        returns_schema: open_return(
            "Termination confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                req_str("bundle_id", "Terminated application bundle ID."),
                SchemaProperty {
                    name: "terminated",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when termination succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.openurl",
        cli_command: "xtoolbox simctl openurl <device> <url>",
        rpc_method: "sim.openurl",
        mcp_tool: "xtoolbox_sim_openurl",
        category: CommandCategory::Simulator,
        summary: "Open an HTTP, HTTPS, or custom scheme URL inside a booted simulator.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Device selector and URL.", SIM_OPENURL_PARAMS),
        returns_schema: open_return(
            "URL launch confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                req_str("url", "Opened URL."),
                SchemaProperty {
                    name: "opened",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when openurl succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.clone",
        cli_command: "xtoolbox simctl clone <device> <new_name>",
        rpc_method: "sim.clone",
        mcp_tool: "xtoolbox_sim_clone",
        category: CommandCategory::Simulator,
        summary: "Clone an existing simulator device under a new display name.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Source device selector and new name.", SIM_CLONE_PARAMS),
        returns_schema: open_return(
            "Cloned simulator device metadata.",
            &[
                req_str("device", "Source simulator device."),
                req_str("new_name", "New cloned device name."),
                SchemaProperty {
                    name: "cloned",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when clone succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.pair",
        cli_command: "xtoolbox simctl pair <watch_device> <phone_device>",
        rpc_method: "sim.pair",
        mcp_tool: "xtoolbox_sim_pair",
        category: CommandCategory::Simulator,
        summary: "Pair a watchOS simulator device with a companion iOS simulator device.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Watch and phone simulator device selectors.",
            SIM_PAIR_PARAMS,
        ),
        returns_schema: open_return(
            "Paired device confirmation object.",
            &[
                req_str("watch_device", "watchOS simulator device."),
                req_str("phone_device", "Companion iOS simulator device."),
                SchemaProperty {
                    name: "paired",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when pairing succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.unpair",
        cli_command: "xtoolbox simctl unpair <pair_udid>",
        rpc_method: "sim.unpair",
        mcp_tool: "xtoolbox_sim_unpair",
        category: CommandCategory::Simulator,
        summary: "Remove a watch/phone simulator pairing by pair UDID.",
        read_only: false,
        destructive: true,
        params_schema: strict_params("Pair UDID to dissolve.", SIM_UNPAIR_PARAMS),
        returns_schema: open_return(
            "Unpair confirmation object.",
            &[
                req_str("pair_udid", "Removed simulator pair UDID."),
                SchemaProperty {
                    name: "unpaired",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when unpairing succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.listapps",
        cli_command: "xtoolbox simctl listapps <device>",
        rpc_method: "sim.listapps",
        mcp_tool: "xtoolbox_sim_listapps",
        category: CommandCategory::Simulator,
        summary: "List installed applications on a simulator device.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Simulator device selector.", SIM_LISTAPPS_PARAMS),
        returns_schema: open_return(
            "Installed simulator applications payload.",
            &[req_str("device", "Inspected simulator device.")],
        ),
    },
    CommandDescriptor {
        id: "sim.getenv",
        cli_command: "xtoolbox simctl getenv <device> <variable>",
        rpc_method: "sim.getenv",
        mcp_tool: "xtoolbox_sim_getenv",
        category: CommandCategory::Simulator,
        summary: "Read an environment variable from a simulator device.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Device selector and environment variable name.",
            SIM_GETENV_PARAMS,
        ),
        returns_schema: open_return(
            "Simulator environment variable value.",
            &[
                req_str("device", "Target simulator device."),
                req_str("variable", "Environment variable name."),
                req_str("value", "Resolved variable value."),
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.keychain",
        cli_command: "xtoolbox simctl keychain <device> <action> [<cert_path>]",
        rpc_method: "sim.keychain",
        mcp_tool: "xtoolbox_sim_keychain",
        category: CommandCategory::Simulator,
        summary: "Add a public certificate or reset the simulator device keychain.",
        read_only: false,
        destructive: true,
        params_schema: strict_params(
            "Device selector, keychain action, and optional certificate path.",
            SIM_KEYCHAIN_PARAMS,
        ),
        returns_schema: open_return(
            "Keychain update confirmation object.",
            &[
                req_str("device", "Target simulator device."),
                req_str("action", "Executed keychain action."),
                SchemaProperty {
                    name: "updated",
                    field_type: SchemaFieldType::Boolean,
                    description: "True when keychain update succeeded.",
                    required: true,
                    enum_values: &[],
                },
            ],
        ),
    },
    CommandDescriptor {
        id: "sim.pool.status",
        cli_command: "xtoolbox xsim pool status --json",
        rpc_method: "sim.pool.status",
        mcp_tool: "xtoolbox_sim_pool_status",
        category: CommandCategory::Pool,
        summary: "Inspect Stage G simulator standby pool capacity and active leases.",
        read_only: true,
        destructive: false,
        params_schema: strict_params("Optional simulator pool filter.", POOL_STATUS_PARAMS),
        returns_schema: open_return("Simulator pool inventory and lease status.", &[]),
    },
    CommandDescriptor {
        id: "sim.pool.lease",
        cli_command: "xtoolbox xsim pool lease --owner <owner> --json",
        rpc_method: "sim.pool.lease",
        mcp_tool: "xtoolbox_sim_pool_lease",
        category: CommandCategory::Pool,
        summary: "Acquire an atomic simulator device lease from a Stage G pool.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Lease owner and optional device/pool filters.",
            POOL_LEASE_PARAMS,
        ),
        returns_schema: open_return("Granted simulator lease receipt.", &[]),
    },
    CommandDescriptor {
        id: "sim.pool.release",
        cli_command: "xtoolbox xsim pool release <lease_id> --json",
        rpc_method: "sim.pool.release",
        mcp_tool: "xtoolbox_sim_pool_release",
        category: CommandCategory::Pool,
        summary: "Release a simulator lease back to the Stage G standby pool.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Lease identifier to release.", POOL_RELEASE_PARAMS),
        returns_schema: open_return("Lease release confirmation.", &[]),
    },
    CommandDescriptor {
        id: "components.rollback",
        cli_command: "xtoolbox rollback <component> --json",
        rpc_method: "components.rollback",
        mcp_tool: "xtoolbox_components_rollback",
        category: CommandCategory::Components,
        summary: "Restore the previous installed version offline.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Restore the previous installed version offline.",
            &[COMPONENT],
        ),
        returns_schema: open_return(
            "components.rollback result.",
            &[
                COMPONENT,
                req_bool("rolled_back", "Whether rollback succeeded."),
                req_str("restored_version", "Restored active version."),
            ],
        ),
    },
    CommandDescriptor {
        id: "components.pin",
        cli_command: "xtoolbox pin <component> <version|--unset> --json",
        rpc_method: "components.pin",
        mcp_tool: "xtoolbox_components_pin",
        category: CommandCategory::Components,
        summary: "Pin a version or clear the pin with unset.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Pin a version or clear the pin with unset.",
            &[
                COMPONENT,
                VERSION,
                opt_bool(
                    "unset",
                    "Clear the existing pin instead of specifying a version.",
                ),
            ],
        ),
        returns_schema: open_return("components.pin result.", &[COMPONENT]),
    },
    CommandDescriptor {
        id: "components.update_check",
        cli_command: "xtoolbox update --check --json",
        rpc_method: "components.update_check",
        mcp_tool: "xtoolbox_components_update_check",
        category: CommandCategory::Components,
        summary: "Inspect installed versions and cached updates without network access.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "components.update_check result.",
            &[
                req_str("channel", "Effective release channel."),
                result_field(
                    "components",
                    SchemaFieldType::Array,
                    "Installed versions and pins.",
                    true,
                ),
            ],
        ),
    },
    CommandDescriptor {
        id: "components.install",
        cli_command: "xtoolbox install <component> [version] --json",
        rpc_method: "components.install",
        mcp_tool: "xtoolbox_components_install",
        category: CommandCategory::Components,
        summary: "Download, verify and activate a component.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Download, verify and activate a component.",
            &[COMPONENT, VERSION],
        ),
        returns_schema: open_return(
            "components.install result.",
            &[COMPONENT, req_str("version", "Installed version.")],
        ),
    },
    CommandDescriptor {
        id: "components.update",
        cli_command: "xtoolbox update [component] [--check] --json",
        rpc_method: "components.update",
        mcp_tool: "xtoolbox_components_update",
        category: CommandCategory::Components,
        summary: "Check or apply signed manifest updates.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Check or apply signed manifest updates.",
            &[
                opt_enum(
                    "component",
                    "Limit updates to one component.",
                    COMPONENT_VALUES,
                ),
                opt_bool("check", "Check without applying updates."),
            ],
        ),
        returns_schema: open_return("components.update result.", &[]),
    },
    CommandDescriptor {
        id: "sim.create",
        cli_command: "xtoolbox simctl create <name> <device_type> [runtime]",
        rpc_method: "sim.create",
        mcp_tool: "xtoolbox_sim_create",
        category: CommandCategory::Simulator,
        summary: "Create a simulator device.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Create a simulator device.",
            &[
                req_str("name", "Device name."),
                opt_str(
                    "device_type",
                    "Identifier from sim.list_devicetypes. Defaults to iPhone 17e.",
                ),
                opt_str(
                    "runtime",
                    "Identifier from sim.runtimes. Omit to let simctl choose.",
                ),
            ],
        ),
        returns_schema: open_return(
            "sim.create result.",
            &[req_str("udid", "New simulator identifier.")],
        ),
    },
    CommandDescriptor {
        id: "sim.delete",
        cli_command: "xtoolbox simctl delete <device>",
        rpc_method: "sim.delete",
        mcp_tool: "xtoolbox_sim_delete",
        category: CommandCategory::Simulator,
        summary: "Delete a simulator device and its data.",
        read_only: false,
        destructive: true,
        params_schema: strict_params("Delete a simulator device and its data.", &[DEVICE]),
        returns_schema: open_return(
            "sim.delete result.",
            &[DEVICE, req_bool("deleted", "Whether deletion succeeded.")],
        ),
    },
    CommandDescriptor {
        id: "sim.erase",
        cli_command: "xtoolbox simctl erase <device>",
        rpc_method: "sim.erase",
        mcp_tool: "xtoolbox_sim_erase",
        category: CommandCategory::Simulator,
        summary: "Erase all contents and settings on a simulator device.",
        read_only: false,
        destructive: true,
        params_schema: strict_params(
            "Erase all contents and settings on a simulator device.",
            &[DEVICE],
        ),
        returns_schema: open_return(
            "sim.erase result.",
            &[DEVICE, req_bool("erased", "Whether erasure succeeded.")],
        ),
    },
    CommandDescriptor {
        id: "sim.run",
        cli_command: "xtoolbox run --app <app_path> [--device <sel>] --json",
        rpc_method: "sim.run",
        mcp_tool: "xtoolbox_sim_run",
        category: CommandCategory::Simulator,
        summary: "Install and launch an app on a simulator or preview the steps.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Install and launch an app on a simulator or preview the steps.",
            &[
                req_str("app_path", "Local app bundle."),
                opt_str("device", "Target simulator selector."),
                opt_bool("terminate_existing", "Terminate a running instance first."),
                opt_str("open_url", "Public URL to open after launch."),
                opt_str("screenshot_path", "Screenshot destination."),
                opt_bool("dry_run", "Plan without launching the app."),
            ],
        ),
        returns_schema: open_return(
            "sim.run result.",
            &[req_bool("dry_run", "Whether this was only a plan.")],
        ),
    },
    CommandDescriptor {
        id: "sim.screenshot",
        cli_command: "xtoolbox simctl io <device> screenshot <output_path>",
        rpc_method: "sim.screenshot",
        mcp_tool: "xtoolbox_sim_screenshot",
        category: CommandCategory::Simulator,
        summary: "Save a simulator screenshot to a local file.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Save a simulator screenshot to a local file.",
            &[DEVICE, req_str("output_path", "Screenshot destination.")],
        ),
        returns_schema: open_return(
            "sim.screenshot result.",
            &[DEVICE, req_str("output_path", "Screenshot destination.")],
        ),
    },
    CommandDescriptor {
        id: "sim.viewer",
        cli_command: "xtoolbox xsim viewer <device>",
        rpc_method: "sim.viewer",
        mcp_tool: "xtoolbox_sim_viewer",
        category: CommandCategory::Simulator,
        summary: "Launch the simulator viewer in the background.",
        read_only: false,
        destructive: false,
        params_schema: strict_params("Launch the simulator viewer in the background.", &[DEVICE]),
        returns_schema: open_return(
            "sim.viewer result.",
            &[
                DEVICE,
                req_bool("launched", "Whether the viewer started."),
                result_field(
                    "pid",
                    SchemaFieldType::Integer,
                    "Viewer process identifier.",
                    true,
                ),
            ],
        ),
    },
    CommandDescriptor {
        id: "apple.status",
        cli_command: "xtoolbox apple status --json",
        rpc_method: "apple.status",
        mcp_tool: "xtoolbox_apple_status",
        category: CommandCategory::Apple,
        summary: "Probe keyring availability without loading Apple sessions.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Probe keyring availability without loading Apple sessions.",
            &[opt_str("account", "Optional Apple Account identifier.")],
        ),
        returns_schema: open_return(
            "apple.status result.",
            &[req_bool(
                "keyring_available",
                "Whether the host supports keyring storage.",
            )],
        ),
    },
    CommandDescriptor {
        id: "apple.import",
        cli_command: "xtoolbox apple import <path> --json",
        rpc_method: "apple.import",
        mcp_tool: "xtoolbox_apple_import",
        category: CommandCategory::Apple,
        summary: "Import a local Apple Artifact by copy or explicit move.",
        read_only: false,
        destructive: false,
        params_schema: strict_params(
            "Import a local Apple Artifact by copy or explicit move.",
            &[
                req_str("path", "Local Apple Artifact."),
                opt_enum(
                    "kind",
                    "Expected archive kind.",
                    &["xcode_xip", "simulator_runtime_dmg"],
                ),
                opt_str("version", "Expected detected version."),
                opt_bool("move_source", "Move the source instead of copying it."),
            ],
        ),
        returns_schema: open_return(
            "apple.import result.",
            &[result_field(
                "record",
                SchemaFieldType::Object,
                "Stored artifact metadata.",
                true,
            )],
        ),
    },
    CommandDescriptor {
        id: "apple.remove",
        cli_command: "xtoolbox apple remove <sha256> --json",
        rpc_method: "apple.remove",
        mcp_tool: "xtoolbox_apple_remove",
        category: CommandCategory::Apple,
        summary: "Remove an unreferenced Apple Artifact by full SHA-256.",
        read_only: false,
        destructive: true,
        params_schema: strict_params(
            "Remove an unreferenced Apple Artifact by full SHA-256.",
            &[req_str("sha256", "Full hexadecimal SHA-256 digest.")],
        ),
        returns_schema: open_return(
            "apple.remove result.",
            &[req_str("sha256", "Removed artifact digest.")],
        ),
    },
    CommandDescriptor {
        id: "device.usb",
        cli_command: "xtoolbox device usb --json",
        rpc_method: "device.usb",
        mcp_tool: "xtoolbox_device_usb",
        category: CommandCategory::Onboarding,
        summary: "Inspect local USB device readiness.",
        read_only: true,
        destructive: false,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "device.usb result.",
            &[req_bool("ready", "Whether prerequisites are available.")],
        ),
    },
    CommandDescriptor {
        id: "symbolicate",
        cli_command: "xtoolbox symbolicate <report_path> [--binary <path>]... --json",
        rpc_method: "symbolicate",
        mcp_tool: "xtoolbox_symbolicate",
        category: CommandCategory::Toolbox,
        summary: "Symbolicate an iOS crash report with optional local binaries.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Symbolicate an iOS crash report with optional local binaries.",
            &[
                req_str("report_path", "Local .ips crash report."),
                SchemaProperty {
                    field_type: SchemaFieldType::StringArray,
                    ..opt_str("binaries", "Paths to Mach-O binaries and .dSYM bundles.")
                },
            ],
        ),
        returns_schema: open_return(
            "symbolicate result.",
            &[req_str("app_name", "Application name.")],
        ),
    },
    CommandDescriptor {
        id: "sign.verify",
        cli_command: "xtoolbox sign --app <path> --verify-only --json",
        rpc_method: "sign.verify",
        mcp_tool: "xtoolbox_sign_verify",
        category: CommandCategory::Toolbox,
        summary: "Verify an app distribution signature or inspect IPA signature files.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Verify an app distribution signature or inspect IPA signature files.",
            &[req_str("path", "Local app bundle or IPA archive.")],
        ),
        returns_schema: open_return("sign.verify result.", &[]),
    },
    CommandDescriptor {
        id: "upload.preflight",
        cli_command: "xtoolbox upload <ipa_path> --dry-run --json",
        rpc_method: "upload.preflight",
        mcp_tool: "xtoolbox_upload_preflight",
        category: CommandCategory::Toolbox,
        summary: "Inspect an IPA and report credential presence without uploading.",
        read_only: true,
        destructive: false,
        params_schema: strict_params(
            "Inspect an IPA and report credential presence without uploading.",
            &[
                req_str("ipa_path", "Local IPA archive."),
                opt_bool(
                    "allow_unsigned",
                    "Allow missing signature files for inspection.",
                ),
            ],
        ),
        returns_schema: open_return(
            "upload.preflight result.",
            &[
                result_field("ipa", SchemaFieldType::Object, "IPA metadata.", true),
                result_field(
                    "auth",
                    SchemaFieldType::Object,
                    "Credential presence flags.",
                    true,
                ),
            ],
        ),
    },
    CommandDescriptor {
        id: "shutdown",
        cli_command: "xtoolbox rpc shutdown --json",
        rpc_method: "shutdown",
        mcp_tool: "xtoolbox_shutdown",
        category: CommandCategory::Toolbox,
        summary: "Request clean shutdown of the local xtoolbox RPC daemon or hub.",
        read_only: false,
        destructive: true,
        params_schema: empty_params("No input parameters required."),
        returns_schema: open_return(
            "Shutdown confirmation object.",
            &[SchemaProperty {
                name: "shutting_down",
                field_type: SchemaFieldType::Boolean,
                description: "Always true when shutdown is accepted.",
                required: true,
                enum_values: &[],
            }],
        ),
    },
];

/// Looks up a command descriptor by its canonical [`CommandDescriptor::id`].
#[must_use]
pub fn find_by_id(id: &str) -> Option<&'static CommandDescriptor> {
    COMMAND_TABLE.iter().find(|entry| entry.id == id)
}

/// Looks up a command descriptor by its [`CommandDescriptor::rpc_method`].
#[must_use]
pub fn find_by_rpc_method(method: &str) -> Option<&'static CommandDescriptor> {
    COMMAND_TABLE
        .iter()
        .find(|entry| entry.rpc_method == method)
}

/// Looks up a command descriptor by its [`CommandDescriptor::mcp_tool`] name.
#[must_use]
pub fn find_by_mcp_tool(tool_name: &str) -> Option<&'static CommandDescriptor> {
    COMMAND_TABLE
        .iter()
        .find(|entry| entry.mcp_tool == tool_name)
}

/// Projects a single [`CommandDescriptor`] into its MCP `tools/list` object representation.
#[must_use]
pub fn descriptor_to_mcp_tool_json(desc: &CommandDescriptor) -> serde_json::Value {
    serde_json::json!({
        "name": desc.mcp_tool,
        "description": desc.summary,
        "inputSchema": desc.params_schema.to_json_value(),
        "annotations": {
            "readOnlyHint": desc.read_only,
            "destructiveHint": desc.destructive,
            "idempotentHint": desc.read_only,
            "openWorldHint": matches!(desc.id, "components.install" | "components.update"),
        }
    })
}

/// Renders [`COMMAND_TABLE`] for `format` and optional `category` filter as structured JSON.
#[must_use]
pub fn export_schema_json(
    format: SchemaFormat,
    category: Option<CommandCategory>,
) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = COMMAND_TABLE
        .iter()
        .filter(|desc| category.is_none_or(|cat| desc.category == cat))
        .map(|desc| project_descriptor(desc, format))
        .collect();
    let count = entries.len();
    match format {
        SchemaFormat::Mcp => serde_json::json!({
            "schema_version": COMMAND_SCHEMA_VERSION,
            "format": format.as_str(),
            "count": count,
            "tools": entries,
        }),
        SchemaFormat::Cli | SchemaFormat::Rpc | SchemaFormat::All => serde_json::json!({
            "schema_version": COMMAND_SCHEMA_VERSION,
            "format": format.as_str(),
            "count": count,
            "commands": entries,
        }),
    }
}

fn project_descriptor(desc: &CommandDescriptor, format: SchemaFormat) -> serde_json::Value {
    match format {
        SchemaFormat::Cli => serde_json::json!({
            "id": desc.id,
            "cli_command": desc.cli_command,
            "category": desc.category,
            "summary": desc.summary,
            "read_only": desc.read_only,
            "destructive": desc.destructive,
        }),
        SchemaFormat::Rpc => serde_json::json!({
            "id": desc.id,
            "rpc_method": desc.rpc_method,
            "category": desc.category,
            "summary": desc.summary,
            "read_only": desc.read_only,
            "destructive": desc.destructive,
            "params_schema": desc.params_schema,
            "returns_schema": desc.returns_schema,
        }),
        SchemaFormat::Mcp => descriptor_to_mcp_tool_json(desc),
        SchemaFormat::All => serde_json::to_value(desc).unwrap_or(serde_json::Value::Null),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const REQUIRED_IDS: [&str; 49] = [
        "ping",
        "schema.list",
        "status",
        "doctor",
        "runtimes.list",
        "setup.plan",
        "engine.plan",
        "engine.set",
        "policykit.plan",
        "components.list",
        "components.rollback_plan",
        "apple.list",
        "sim.devices",
        "sim.runtimes",
        "sim.list_devicetypes",
        "sim.boot",
        "sim.standby",
        "sim.prewarm",
        "sim.shutdown",
        "sim.terminate",
        "sim.openurl",
        "sim.clone",
        "sim.pair",
        "sim.unpair",
        "sim.listapps",
        "sim.getenv",
        "sim.keychain",
        "sim.pool.status",
        "sim.pool.lease",
        "sim.pool.release",
        "components.rollback",
        "components.pin",
        "components.update_check",
        "components.install",
        "components.update",
        "sim.create",
        "sim.delete",
        "sim.erase",
        "sim.run",
        "sim.screenshot",
        "sim.viewer",
        "apple.status",
        "apple.import",
        "apple.remove",
        "device.usb",
        "symbolicate",
        "sign.verify",
        "upload.preflight",
        "shutdown",
    ];

    #[test]
    fn command_table_contains_all_required_commands_with_unique_identifiers() {
        assert_eq!(COMMAND_TABLE.len(), REQUIRED_IDS.len());
        let mut ids = BTreeSet::new();
        let mut rpcs = BTreeSet::new();
        let mut mcps = BTreeSet::new();

        for desc in COMMAND_TABLE {
            assert_ne!(desc.id, "");
            assert_ne!(desc.cli_command, "");
            assert_ne!(desc.rpc_method, "");
            assert_ne!(desc.mcp_tool, "");
            assert_ne!(desc.summary, "");
            assert!(
                desc.mcp_tool
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "invalid mcp_tool '{}'",
                desc.mcp_tool
            );
            assert!(ids.insert(desc.id), "duplicate id {}", desc.id);
            assert!(
                rpcs.insert(desc.rpc_method),
                "duplicate rpc {}",
                desc.rpc_method
            );
            assert!(
                mcps.insert(desc.mcp_tool),
                "duplicate mcp {}",
                desc.mcp_tool
            );
            assert_eq!(find_by_id(desc.id), Some(desc));
            assert_eq!(find_by_rpc_method(desc.rpc_method), Some(desc));
            assert_eq!(find_by_mcp_tool(desc.mcp_tool), Some(desc));
        }

        for required in REQUIRED_IDS {
            assert!(find_by_id(required).is_some(), "missing command {required}");
        }
    }

    #[test]
    fn warm_standby_commands_require_a_device_and_confirm_the_operation() {
        for (verb, flag) in [("standby", "standby"), ("prewarm", "prewarmed")] {
            let id = format!("sim.{verb}");
            let desc = find_by_id(&id).unwrap();
            assert_eq!(desc.category, CommandCategory::Simulator);
            assert_eq!(desc.rpc_method, id);
            assert_eq!(desc.cli_command, format!("xtoolbox simctl {verb} <device>"));
            assert_eq!(desc.mcp_tool, format!("xtoolbox_sim_{verb}"));
            assert!(!desc.read_only);
            assert!(!desc.destructive);
            let params = desc.params_schema.to_json_value();
            assert_eq!(params["required"], serde_json::json!(["device"]));
            assert_eq!(params["properties"]["device"]["type"], "string");
            let result = desc.returns_schema.to_json_value();
            assert_eq!(result["required"], serde_json::json!(["device", flag]));
            assert_eq!(result["properties"][flag]["type"], "boolean");
        }
    }

    #[test]
    fn every_command_has_valid_json_schema_params_and_returns() {
        for desc in COMMAND_TABLE {
            let params = serde_json::to_value(desc.params_schema).unwrap();
            assert_eq!(params["type"], "object");
            assert!(params["properties"].is_object());
            assert_eq!(params["additionalProperties"], false);

            let returns = serde_json::to_value(desc.returns_schema).unwrap();
            assert!(matches!(returns["type"].as_str(), Some("object" | "array")));

            let mcp = descriptor_to_mcp_tool_json(desc);
            assert_eq!(mcp["name"], desc.mcp_tool);
            assert_eq!(mcp["inputSchema"]["type"], "object");
            assert_eq!(mcp["annotations"]["readOnlyHint"], desc.read_only);
            assert_eq!(mcp["annotations"]["destructiveHint"], desc.destructive);
            assert_eq!(mcp["annotations"]["idempotentHint"], desc.read_only);
            assert_eq!(
                mcp["annotations"]["openWorldHint"],
                matches!(desc.id, "components.install" | "components.update")
            );
        }

        let boot = find_by_id("sim.boot").unwrap();
        let boot_params = boot.params_schema.to_json_value();
        assert_eq!(boot_params["required"], serde_json::json!(["device"]));
        assert_eq!(boot_params["properties"]["fresh"]["type"], "boolean");

        let keychain = find_by_id("sim.keychain").unwrap();
        let kc_params = keychain.params_schema.to_json_value();
        assert_eq!(
            kc_params["properties"]["action"]["enum"],
            serde_json::json!(["add-root-cert", "add-cert", "reset"])
        );
    }

    #[test]
    fn schema_exports_and_filters_parse_cleanly_and_reject_bad_inputs() {
        assert_eq!(SchemaFormat::parse("cli"), Some(SchemaFormat::Cli));
        assert_eq!(SchemaFormat::parse("RPC"), Some(SchemaFormat::Rpc));
        assert_eq!(SchemaFormat::parse("mcp"), Some(SchemaFormat::Mcp));
        assert_eq!(SchemaFormat::parse("all"), Some(SchemaFormat::All));
        assert_eq!(SchemaFormat::parse("graphql"), None);

        assert_eq!(CommandCategory::parse("pool"), Some(CommandCategory::Pool));
        assert_eq!(CommandCategory::parse("unknown"), None);

        let mcp_pool = export_schema_json(SchemaFormat::Mcp, Some(CommandCategory::Pool));
        assert_eq!(mcp_pool["count"], 3);
        assert_eq!(mcp_pool["tools"].as_array().unwrap().len(), 3);

        let full = export_schema_json(SchemaFormat::All, None);
        assert_eq!(full["count"], COMMAND_TABLE.len());
        assert_eq!(
            full["commands"].as_array().unwrap().len(),
            COMMAND_TABLE.len()
        );
    }
}
