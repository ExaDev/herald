//! Command line subcommands derived from Herald contracts, so a product's capability-backed commands cannot drift from the registry: the arguments come from each input schema, the help from its metadata, and `--json`, `--yes` and `--key` from what the contract is.
//!
//! [`derive()`] reads the contracts exposed on [`Surface::Cli`] and returns a [`Derived`]. A product mounts [`Derived::commands`] next to its own clap commands, matches the command line, and passes the matches to [`Derived::invocation`]. It runs the [`Invocation`] in process with [`invoke`] and prints the [`Rendered`] result. Product workflows that are not capabilities stay ordinary clap commands.
//!
//! A command is named by its capability: `pin.add` is `pin add`, nested under a `pin` command that several capabilities can share. A product renames or aliases a command with [`Overrides`], for example to keep the names it already ships.
//!
//! Each property of an input schema's root object is a `--kebab-case` option. A string, integer, number or boolean property takes a typed value (a boolean takes `true` or `false`, and bare `--flag` means true), a string property with an `enum` takes one of its values, and an array of those repeats the option. A property that may be absent (an `Option` in Rust, written in the schema as `null` beside its type) is read as the property it wraps. Anything else, such as an object or a property described by `oneOf`, takes its value as JSON text. A property in the schema's `required` list is a required option. `--input-json` takes the whole input as JSON instead of options.

use clap::{Arg, ArgAction, ArgMatches, Command, builder::PossibleValuesParser, value_parser};
use herald::{
    Cancellation, CapabilityId, Contract, DispatchError, Dispatcher, Kind, Outcome, Request,
    Resource,
    exposure::{Exposure, Surface},
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt;

/// Options every derived command defines itself, so a property may not use one of these names.
const RESERVED: [&str; 4] = ["json", "yes", "key", "input-json"];

/// How a product names a capability's command, when the name derived from the capability is not the one it ships.
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    names: BTreeMap<CapabilityId, Naming>,
    renderers: BTreeMap<CapabilityId, Renderer>,
    groups: BTreeMap<Vec<String>, String>,
    keyless: bool,
}

/// How a capability's successful result reads on a terminal, from its JSON.
pub type Renderer = fn(&Value) -> String;

/// A command's path and the aliases of its last word.
#[derive(Clone, Debug)]
pub struct Naming {
    path: Vec<String>,
    aliases: Vec<String>,
    /// Input properties taken as positional arguments, in this order, instead of as options.
    positional: Vec<String>,
    /// Input properties whose option has a name other than the one the property gives it, by property.
    options: BTreeMap<String, String>,
    /// List properties whose option takes several values in one argument, split at this character, by property.
    delimiters: BTreeMap<String, char>,
}

impl Naming {
    /// A command reached by `path`, for example `["pin", "add"]` or `["unpin"]`.
    pub fn new(path: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            path: path.into_iter().map(Into::into).collect(),
            aliases: Vec::new(),
            positional: Vec::new(),
            options: BTreeMap::new(),
            delimiters: BTreeMap::new(),
        }
    }

    /// Names the option for the input property `property` as `--long`, so a product keeps an option such as `--cap` for a property called `capabilities`.
    #[must_use]
    pub fn option(mut self, property: impl Into<String>, long: impl Into<String>) -> Self {
        self.options.insert(property.into(), long.into());
        self
    }

    /// Lets the option of the list property `property` take several values in one argument, split at `separator`, as in `--cap status:read,pin:write`. The option can still be repeated.
    #[must_use]
    pub fn delimited(mut self, property: impl Into<String>, separator: char) -> Self {
        self.delimiters.insert(property.into(), separator);
        self
    }

    /// Takes the input property `property` as the next positional argument instead of as an option, so a product keeps a command line such as `pin <path>`. A positional argument is required when the schema requires the property. At most one repeated property can be positional, and it must be the last.
    #[must_use]
    pub fn positional(mut self, property: impl Into<String>) -> Self {
        self.positional.push(property.into());
        self
    }

    /// Also accepts `alias` in place of the command's last word.
    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.aliases.push(alias.into());
        self
    }
}

impl Overrides {
    pub fn new() -> Self {
        Self::default()
    }

    /// Leaves `--key` off every operation's command. A command line that runs a capability with [`invoke`] has no runtime behind it to record the operation, so an idempotency key would be accepted and do nothing; a product that serves a runtime to its commands keeps the option.
    #[must_use]
    pub fn without_keys(mut self) -> Self {
        self.keyless = true;
        self
    }

    /// Names the command for `capability`.
    pub fn name(mut self, capability: CapabilityId, naming: Naming) -> Self {
        self.names.insert(capability, naming);
        self
    }

    /// Describes the command group at `path`, the command that only holds other commands (`cache` over `cache warm`), so it has help text of its own. A path that is not a group is refused when the commands are derived.
    #[must_use]
    pub fn group(
        mut self,
        path: impl IntoIterator<Item = impl Into<String>>,
        about: impl Into<String>,
    ) -> Self {
        self.groups
            .insert(path.into_iter().map(Into::into).collect(), about.into());
        self
    }

    /// Shows the successful result of `capability` as `renderer` writes it, instead of as `key: value` lines. `--json` still prints the JSON, so a script never depends on the wording.
    pub fn human(mut self, capability: CapabilityId, renderer: Renderer) -> Self {
        self.renderers.insert(capability, renderer);
        self
    }
}

/// Why contracts could not be turned into commands. The registry is wrong, so a product finds out when it builds its command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeriveError {
    /// Two capabilities, or a capability and a command group, want the same command path.
    Collision { path: Vec<String> },
    /// A capability's command path is empty.
    EmptyPath { capability: CapabilityId },
    /// An option was named, or a list delimited, for an input property the capability does not have.
    UnknownOption {
        capability: CapabilityId,
        property: String,
    },
    /// A property was given a delimiter but is not a list.
    NotAList {
        capability: CapabilityId,
        property: String,
    },
    /// A description was given for a path that no command group has.
    UnknownGroup { path: Vec<String> },
    /// An input property would be an option that a derived command defines itself.
    ReservedOption {
        capability: CapabilityId,
        option: String,
    },
    /// Two input properties of one capability give the same option name.
    DuplicateOption {
        capability: CapabilityId,
        option: String,
    },
    /// A command names as positional an input property the schema does not have.
    UnknownPositional {
        capability: CapabilityId,
        property: String,
    },
    /// A capability's input schema does not describe an object, so it has no options to derive. It is left out of the command line rather than guessed at.
    NotAnObject { capability: CapabilityId },
}

impl fmt::Display for DeriveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Collision { path } => {
                write!(f, "two commands share the path `{}`", path.join(" "))
            }
            Self::EmptyPath { capability } => {
                write!(
                    f,
                    "capability {}.v{} has an empty command path",
                    capability.name, capability.version
                )
            }
            Self::ReservedOption { capability, option } => write!(
                f,
                "capability {}.v{} has an input property whose option `--{option}` is reserved",
                capability.name, capability.version
            ),
            Self::DuplicateOption { capability, option } => write!(
                f,
                "capability {}.v{} has two input properties that both become `--{option}`",
                capability.name, capability.version
            ),
            Self::UnknownPositional {
                capability,
                property,
            } => write!(
                f,
                "capability {}.v{} has no input property `{property}` to take as a positional argument",
                capability.name, capability.version
            ),
            Self::UnknownOption {
                capability,
                property,
            } => write!(
                f,
                "capability {}.v{} has no input property `{property}` to name an option for",
                capability.name, capability.version
            ),
            Self::NotAList {
                capability,
                property,
            } => write!(
                f,
                "capability {}.v{} has an input property `{property}` that is not a list, so it cannot take a delimiter",
                capability.name, capability.version
            ),
            Self::UnknownGroup { path } => write!(
                f,
                "`{}` is described as a command group, but no command group has that path",
                path.join(" ")
            ),
            Self::NotAnObject { capability } => write!(
                f,
                "capability {}.v{} has an input schema that does not describe an object",
                capability.name, capability.version
            ),
        }
    }
}

impl std::error::Error for DeriveError {}

/// How an option's value is read.
#[derive(Clone, Debug)]
enum Reading {
    Text,
    Integer,
    Number,
    Boolean,
    Choice(Vec<String>),
    /// JSON text, for a schema that is not a plain scalar.
    Json,
}

#[derive(Clone, Debug)]
struct Property {
    name: String,
    option: String,
    value: Reading,
    repeated: bool,
    delimiter: Option<char>,
}

#[derive(Clone, Debug)]
struct Route {
    capability: CapabilityId,
    properties: Vec<Property>,
    operation: bool,
    confirmation_required: bool,
}

/// The commands derived from a registry, and what is needed to read a command line back into a request.
#[derive(Clone, Debug)]
pub struct Derived {
    commands: Vec<Command>,
    routes: BTreeMap<Vec<String>, Route>,
    renderers: BTreeMap<CapabilityId, Renderer>,
}

/// A capability call read from the command line.
#[derive(Clone, Debug, PartialEq)]
pub struct Invocation {
    pub capability: CapabilityId,
    pub input: Value,
    /// `--json` was given: print the result as JSON.
    pub json: bool,
    /// `--yes` was given. It is the local operator's consent, which the product's confirmer reads from [`Request::confirmed`].
    pub yes: bool,
    /// `--key`, for an operation.
    pub key: Option<String>,
}

/// Why a command line could not become an [`Invocation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgError(pub String);

impl fmt::Display for ArgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgError {}

fn kebab(name: &str) -> String {
    let mut out = String::new();
    for (index, c) in name.chars().enumerate() {
        if c == '_' {
            out.push('-');
        } else if c.is_ascii_uppercase() {
            if index > 0 && !out.ends_with('-') {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The scalar a schema describes, if it is one: the first type that is not `null`, with an `enum` of strings as a choice. A `null` among the choices only says the property may be absent.
fn scalar(schema: &Value) -> Option<Reading> {
    if let Some(choices) = schema.get("enum").and_then(Value::as_array) {
        let names: Option<Vec<String>> = choices
            .iter()
            .filter(|c| !c.is_null())
            .map(|c| c.as_str().map(str::to_owned))
            .collect();
        return names.map(Reading::Choice);
    }
    let kind = match schema.get("type")? {
        Value::String(kind) => kind.as_str(),
        Value::Array(kinds) => kinds
            .iter()
            .filter_map(Value::as_str)
            .find(|k| *k != "null")?,
        _ => return None,
    };
    match kind {
        "string" => Some(Reading::Text),
        "integer" => Some(Reading::Integer),
        "number" => Some(Reading::Number),
        "boolean" => Some(Reading::Boolean),
        _ => None,
    }
}

/// The schema of a property that may be absent, without the wrapper that says so: `anyOf` or `oneOf` of the real schema and `null` becomes the real schema, which keeps the property's own description.
fn present(schema: &Value) -> Value {
    for key in ["anyOf", "oneOf"] {
        let Some(arms) = schema.get(key).and_then(Value::as_array) else {
            continue;
        };
        let mut others = arms
            .iter()
            .filter(|arm| arm.get("type").and_then(Value::as_str) != Some("null"));
        if arms.len() == 2
            && let (Some(inner), None) = (others.next(), others.next())
        {
            let mut inner = inner.clone();
            if let (Some(object), Some(description)) =
                (inner.as_object_mut(), schema.get("description"))
            {
                object
                    .entry("description")
                    .or_insert_with(|| description.clone());
            }
            return inner;
        }
    }
    schema.clone()
}

/// Whether a schema's type is an array, alone or beside `null`.
fn is_array(schema: &Value) -> bool {
    match schema.get("type") {
        Some(Value::String(kind)) => kind == "array",
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "array"),
        _ => false,
    }
}

fn property_of(schema: &Value) -> (Reading, bool) {
    let schema = &present(schema);
    if let Some(value) = scalar(schema) {
        return (value, false);
    }
    if is_array(schema)
        && let Some(value) = schema.get("items").map(present).as_ref().and_then(scalar)
    {
        return (value, true);
    }
    (Reading::Json, false)
}

fn description(schema: &Value) -> Option<String> {
    schema
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn argument(
    property: &Property,
    required: bool,
    help: Option<String>,
    position: Option<usize>,
) -> Arg {
    let mut arg = Arg::new(property.name.clone());
    arg = match position {
        // A positional argument is named by its value, not a flag.
        Some(index) => arg.index(index).value_name(property.option.to_uppercase()),
        None => arg.long(property.option.clone()),
    };
    if required {
        // `--input-json` supplies the whole input instead of the options.
        arg = arg.required_unless_present("input-json");
    }
    if let Some(help) = help {
        arg = arg.help(help);
    }
    arg = match &property.value {
        Reading::Text | Reading::Json => arg.value_parser(value_parser!(String)),
        Reading::Integer => arg.value_parser(value_parser!(i64)),
        Reading::Number => arg.value_parser(value_parser!(f64)),
        Reading::Boolean => arg
            .value_parser(value_parser!(bool))
            .num_args(0..=1)
            .default_missing_value("true"),
        Reading::Choice(choices) => arg.value_parser(PossibleValuesParser::new(choices.clone())),
    };
    if property.repeated {
        arg = arg.action(ArgAction::Append);
        if let Some(separator) = property.delimiter {
            arg = arg.value_delimiter(separator);
        }
    }
    arg
}

fn leaf(
    name: &str,
    contract: &Contract,
    naming: Option<&Naming>,
    keyed: bool,
) -> Result<(Command, Route), DeriveError> {
    let capability = contract.id.clone();
    let schema = &contract.input_schema;
    // A schema that does not say `type: object` still describes no object to derive options from.
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(DeriveError::NotAnObject { capability });
    }
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut command = Command::new(name.to_owned());
    if let Some(naming) = naming {
        for alias in &naming.aliases {
            command = command.visible_alias(alias.clone());
        }
    }
    let about = contract
        .metadata
        .title
        .clone()
        .unwrap_or_else(|| format!("{} (version {})", contract.id.name, contract.id.version));
    command = command.about(about);
    if let Some(long) = &contract.metadata.description {
        command = command.long_about(long.clone());
    }
    let mut properties = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    if let Some(declared) = schema.get("properties").and_then(Value::as_object) {
        for (property_name, property_schema) in declared {
            let option = naming
                .and_then(|naming| naming.options.get(property_name))
                .cloned()
                .unwrap_or_else(|| kebab(property_name));
            if RESERVED.contains(&option.as_str()) {
                return Err(DeriveError::ReservedOption { capability, option });
            }
            if taken.contains(&option) {
                return Err(DeriveError::DuplicateOption { capability, option });
            }
            taken.push(option.clone());
            let (value, repeated) = property_of(property_schema);
            let delimiter = naming.and_then(|naming| naming.delimiters.get(property_name).copied());
            if delimiter.is_some() && !repeated {
                return Err(DeriveError::NotAList {
                    capability,
                    property: property_name.clone(),
                });
            }
            let property = Property {
                name: property_name.clone(),
                option,
                value,
                repeated,
                delimiter,
            };
            command = command.arg(
                argument(
                    &property,
                    required.contains(&property_name.as_str()),
                    description(property_schema),
                    naming
                        .and_then(|naming| {
                            naming
                                .positional
                                .iter()
                                .position(|name| name == property_name)
                        })
                        .map(|index| index + 1),
                )
                .conflicts_with("input-json"),
            );
            properties.push(property);
        }
    }
    if let Some(naming) = naming
        && let Some(missing) = naming
            .positional
            .iter()
            .find(|name| !properties.iter().any(|p| &p.name == *name))
    {
        return Err(DeriveError::UnknownPositional {
            capability,
            property: missing.clone(),
        });
    }
    if let Some(naming) = naming
        && let Some(missing) = naming
            .options
            .keys()
            .chain(naming.delimiters.keys())
            .find(|name| !properties.iter().any(|p| &p.name == *name))
    {
        return Err(DeriveError::UnknownOption {
            capability,
            property: missing.clone(),
        });
    }
    let operation = contract.kind == Kind::Operation;
    command = command
        .arg(
            Arg::new("input-json")
                .long("input-json")
                .value_name("JSON")
                .help("The whole input as JSON, instead of options")
                .value_parser(value_parser!(String)),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Print the result as JSON"),
        );
    if contract.confirmation_required {
        command = command.arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Confirm without being asked"),
        );
    }
    if operation && keyed {
        command = command.arg(
            Arg::new("key")
                .long("key")
                .value_name("KEY")
                .help("An idempotency key, so a retry does not repeat the operation")
                .value_parser(value_parser!(String)),
        );
    }
    Ok((
        command,
        Route {
            capability: contract.id.clone(),
            properties,
            operation,
            confirmation_required: contract.confirmation_required,
        },
    ))
}

/// Derives a command for every contract exposed on [`Surface::Cli`], in the order of `contracts`. A group is a command that only holds other commands, and it is created for the shared words of paths.
pub fn derive<'a>(
    contracts: impl IntoIterator<Item = &'a Contract>,
    exposure: &Exposure,
    overrides: &Overrides,
) -> Result<Derived, DeriveError> {
    let mut routes: BTreeMap<Vec<String>, Route> = BTreeMap::new();
    let mut leaves: Vec<(Vec<String>, Command)> = Vec::new();
    for contract in contracts {
        if !exposure.exposes(Surface::Cli, &contract.id)
            || matches!(
                contract.kind,
                Kind::Subscription | Kind::Content | Kind::Stream
            )
        {
            continue;
        }
        let naming = overrides.names.get(&contract.id);
        let path: Vec<String> = match naming {
            Some(naming) => naming.path.clone(),
            None => contract.id.name.split('.').map(kebab).collect(),
        };
        let Some(last) = path.last() else {
            return Err(DeriveError::EmptyPath {
                capability: contract.id.clone(),
            });
        };
        let (command, route) = leaf(last, contract, naming, !overrides.keyless)?;
        if routes.insert(path.clone(), route).is_some() {
            return Err(DeriveError::Collision { path });
        }
        leaves.push((path, command));
    }
    // A path may not be both a command and the start of another path.
    for (path, _) in &leaves {
        for other in routes.keys() {
            if other.len() > path.len() && other[..path.len()] == path[..] {
                return Err(DeriveError::Collision { path: path.clone() });
            }
        }
    }
    let commands = group(leaves, &mut Vec::new(), &overrides.groups);
    for path in overrides.groups.keys() {
        if !commands_hold_group(&commands, path) {
            return Err(DeriveError::UnknownGroup { path: path.clone() });
        }
    }
    Ok(Derived {
        commands,
        routes,
        renderers: overrides.renderers.clone(),
    })
}

/// Nests leaves under the commands their paths share.
fn group(
    leaves: Vec<(Vec<String>, Command)>,
    prefix: &mut Vec<String>,
    abouts: &BTreeMap<Vec<String>, String>,
) -> Vec<Command> {
    let mut order: Vec<String> = Vec::new();
    let mut tops: BTreeMap<String, Vec<(Vec<String>, Command)>> = BTreeMap::new();
    for (path, command) in leaves {
        let head = path[0].clone();
        if !tops.contains_key(&head) {
            order.push(head.clone());
        }
        tops.entry(head)
            .or_default()
            .push((path[1..].to_vec(), command));
    }
    order
        .into_iter()
        .map(|head| {
            let members = tops.remove(&head).expect("every head was recorded");
            if members.len() == 1 && members[0].0.is_empty() {
                let (_, command) = members.into_iter().next().expect("one member");
                return command;
            }
            prefix.push(head.clone());
            let children = group(
                members
                    .into_iter()
                    .filter(|(rest, _)| !rest.is_empty())
                    .collect(),
                prefix,
                abouts,
            );
            let mut command = Command::new(head)
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommands(children);
            if let Some(about) = abouts.get(prefix.as_slice()) {
                command = command.about(about.clone());
            }
            prefix.pop();
            command
        })
        .collect()
}

/// Whether `path` names a group (a command with subcommands) among `commands`.
fn commands_hold_group(commands: &[Command], path: &[String]) -> bool {
    let Some((head, rest)) = path.split_first() else {
        return false;
    };
    commands
        .iter()
        .find(|command| command.get_name() == head)
        .is_some_and(|command| {
            let children: Vec<Command> = command.get_subcommands().cloned().collect();
            !children.is_empty() && (rest.is_empty() || commands_hold_group(&children, rest))
        })
}

impl Derived {
    /// What `invocation` prints and how it exits, given its `result`: [`render`], except that a success of a capability the product gave a renderer to reads as that renderer writes it, unless `--json` was given.
    pub fn render(
        &self,
        invocation: &Invocation,
        result: &Result<Outcome, DispatchError>,
    ) -> Rendered {
        if let (false, Ok(Outcome::Success(value)), Some(renderer)) = (
            invocation.json,
            result,
            self.renderers.get(&invocation.capability),
        ) {
            return Rendered {
                stdout: format!("{}\n", renderer(value)),
                stderr: String::new(),
                code: 0,
            };
        }
        render(result, invocation.json)
    }

    /// The commands to mount in the product's own clap command, each a top-level word.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// Reads the matched command line into an invocation. `matches` are the matches of the command the derived commands were mounted in. `Ok(None)` means the command line chose something else, such as one of the product's own commands.
    pub fn invocation(&self, matches: &ArgMatches) -> Result<Option<Invocation>, ArgError> {
        let mut path = Vec::new();
        let mut current = matches;
        while let Some((name, next)) = current.subcommand() {
            path.push(name.to_owned());
            current = next;
        }
        let Some(route) = self.routes.get(&path) else {
            return Ok(None);
        };
        let input = if let Some(text) = current.get_one::<String>("input-json") {
            serde_json::from_str(text)
                .map_err(|e| ArgError(format!("`--input-json` is not JSON: {e}")))?
        } else {
            let mut input = Map::new();
            for property in &route.properties {
                if let Some(value) = read(current, property)? {
                    input.insert(property.name.clone(), value);
                }
            }
            Value::Object(input)
        };
        Ok(Some(Invocation {
            capability: route.capability.clone(),
            input,
            json: current.get_flag("json"),
            yes: route.confirmation_required && current.get_flag("yes"),
            key: if route.operation {
                current.get_one::<String>("key").cloned()
            } else {
                None
            },
        }))
    }
}

fn read(matches: &ArgMatches, property: &Property) -> Result<Option<Value>, ArgError> {
    let id = property.name.as_str();
    if matches.value_source(id).is_none() {
        return Ok(None);
    }
    let one = |matches: &ArgMatches| -> Result<Vec<Value>, ArgError> {
        Ok(match &property.value {
            Reading::Text | Reading::Choice(_) => matches
                .get_many::<String>(id)
                .into_iter()
                .flatten()
                .map(|v| json!(v))
                .collect(),
            Reading::Integer => matches
                .get_many::<i64>(id)
                .into_iter()
                .flatten()
                .map(|v| json!(v))
                .collect(),
            Reading::Number => matches
                .get_many::<f64>(id)
                .into_iter()
                .flatten()
                .map(|v| json!(v))
                .collect(),
            Reading::Boolean => matches
                .get_many::<bool>(id)
                .into_iter()
                .flatten()
                .map(|v| json!(v))
                .collect(),
            Reading::Json => matches
                .get_many::<String>(id)
                .into_iter()
                .flatten()
                .map(|text| {
                    serde_json::from_str(text)
                        .map_err(|e| ArgError(format!("`--{}` is not JSON: {e}", property.option)))
                })
                .collect::<Result<_, _>>()?,
        })
    };
    let mut values = one(matches)?;
    Ok(if property.repeated {
        Some(Value::Array(values))
    } else {
        values.pop()
    })
}

/// Runs an invocation in process, as `identity`. `confirmed` is the operator's `--yes`, which the product's confirmer reads; the dispatcher still authorises, validates and audits as for any caller.
pub async fn invoke(
    dispatcher: &Dispatcher,
    invocation: &Invocation,
    identity: &str,
    cancellation: Cancellation,
) -> Result<Outcome, DispatchError> {
    dispatcher
        .dispatch(
            Request {
                capability: invocation.capability.clone(),
                identity: identity.to_owned(),
                input: invocation.input.clone(),
                confirmed: invocation.yes,
                confirmation: None,
                context: None,
                resource: Resource::Unscoped,
            },
            cancellation,
        )
        .await
}

/// What a command prints and how it exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    pub stdout: String,
    pub stderr: String,
    /// 0 for a success, 1 for a failure, 2 when the outcome is unknown and the operation may have run.
    pub code: i32,
}

/// The result of an invocation as the command line shows it. With `json`, the outcome's value is printed as JSON; otherwise an object is a `key: value` line for each field and anything else is JSON.
pub fn render(result: &Result<Outcome, DispatchError>, json: bool) -> Rendered {
    let show = |value: &Value| {
        if json {
            serde_json::to_string_pretty(value).expect("a JSON value serialises")
        } else {
            human(value)
        }
    };
    match result {
        Ok(Outcome::Success(value)) => Rendered {
            stdout: format!("{}\n", show(value)),
            stderr: String::new(),
            code: 0,
        },
        Ok(Outcome::Error(value)) => Rendered {
            stdout: String::new(),
            stderr: format!("{}\n", show(value)),
            code: 1,
        },
        Ok(Outcome::Unknown(value)) => Rendered {
            stdout: String::new(),
            stderr: format!(
                "the outcome is unknown, so the operation may have run\n{}\n",
                show(value)
            ),
            code: 2,
        },
        // The wording is the network adapters', since a dispatch error displays as their message.
        Err(error) => Rendered {
            stdout: String::new(),
            stderr: format!("{error}\n"),
            code: 1,
        },
    }
}

fn human(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| match value {
                Value::String(text) => format!("{key}: {text}"),
                other => format!("{key}: {other}"),
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Array(items) => items.iter().map(human).collect::<Vec<_>>().join("\n"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reading(schema: &Value) -> (String, bool) {
        let (reading, repeated) = property_of(schema);
        (format!("{reading:?}"), repeated)
    }

    #[test]
    fn a_property_that_may_be_absent_is_read_like_one_that_may_not() {
        let choice = json!({"type": "string", "enum": ["fork", "reject"]});
        let expected = reading(&choice);
        assert_eq!(expected.0, r#"Choice(["fork", "reject"])"#);
        // `Option<enum>` as a type list with a null choice, and as `anyOf` with null.
        assert_eq!(
            reading(&json!({"type": ["string", "null"], "enum": ["fork", "reject", null]})),
            expected
        );
        assert_eq!(
            reading(&json!({"anyOf": [choice, {"type": "null"}]})),
            expected
        );
        // `Option<Vec<String>>`.
        assert_eq!(
            reading(&json!({"type": ["array", "null"], "items": {"type": "string"}})),
            ("Text".to_owned(), true)
        );
        // A schema with two real alternatives is still JSON text.
        assert_eq!(
            reading(&json!({"anyOf": [{"type": "string"}, {"type": "integer"}]})),
            ("Json".to_owned(), false)
        );
    }
}
