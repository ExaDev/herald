use clap::Command;
use herald::{
    Authorizer, Cancellation, CapabilityId, Clock, Confirmer, Contract, DispatchError, Dispatcher,
    Handler, Kind, Observer, Outcome, PortFuture, Request, Support, cancellation,
    exposure::{Exposure, Surface},
};
use herald_cli::{DeriveError, Naming, Overrides, derive, invoke, render};
use serde_json::{Value, json};
use std::sync::Arc;

struct Ports {
    confirm: bool,
}
impl Authorizer for Ports {
    fn authorize<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        Box::pin(async move { r.identity == "operator" })
    }
}
impl Confirmer for Ports {
    // The local operator's `--yes` is carried as `confirmed`, which this terminal confirmer honours.
    fn confirm<'a>(&'a self, r: &'a Request, _: &'a Contract) -> PortFuture<'a, bool> {
        let confirmed = r.confirmed && self.confirm;
        Box::pin(async move { confirmed })
    }
}
impl Clock for Ports {
    fn now(&self) -> u64 {
        0
    }
}
impl Observer for Ports {
    fn finished(&self, _: &Request, _: u64, _: &Result<Outcome, DispatchError>) {}
    fn subscription_opened(&self, _: &Request, _: u64, _: &Result<(), DispatchError>) {}
}

/// Answers with what it was asked, so a test sees the input the command line produced.
struct Echo(fn(Value) -> Outcome);
impl Handler for Echo {
    fn invoke<'a>(&'a self, r: &'a Request, _: Cancellation) -> PortFuture<'a, Outcome> {
        let outcome = (self.0)(r.input.clone());
        Box::pin(async move { outcome })
    }
}

fn id(name: &str) -> CapabilityId {
    CapabilityId {
        name: name.into(),
        version: 1,
    }
}

fn contract(name: &str, kind: Kind, input: Value) -> Contract {
    Contract {
        id: id(name),
        kind,
        input_schema: input,
        output_schema: json!({"type": "object"}),
        error_schema: json!({"type": "object"}),
        event_schema: json!(true),
        required_capabilities: vec![],
        confirmation_required: false,
        support: Support::Supported,
        metadata: herald::Metadata::default(),
        resource: None,
        secrets: herald::Secrets::default(),
        content: None,
    }
}

fn pin_input() -> Value {
    json!({
        "type": "object",
        "required": ["path_glob"],
        "properties": {
            "path_glob": {"type": "string", "description": "What to pin"},
            "recursive": {"type": "boolean"},
            "depth": {"type": "integer"},
            "ratio": {"type": "number"},
            "mode": {"enum": ["fast", "slow"]},
            "tags": {"type": "array", "items": {"type": "string"}},
            "limits": {"type": "object"}
        },
        "additionalProperties": false
    })
}

struct Registry {
    dispatcher: Dispatcher,
    exposure: Exposure,
}

fn registry(confirm: bool) -> Registry {
    let ports = Arc::new(Ports { confirm });
    let mut d = Dispatcher::new(ports.clone(), ports.clone(), ports.clone(), ports);
    let echo = |f: fn(Value) -> Outcome| Arc::new(Echo(f));
    d.register(
        contract("pin.add", Kind::Operation, pin_input()),
        echo(|input| Outcome::Success(json!({"changed": true, "input": input}))),
    )
    .unwrap();
    d.register(
        contract("pin.list", Kind::Query, json!({"type": "object"})),
        echo(|_| Outcome::Success(json!({"pins": 2}))),
    )
    .unwrap();
    let mut remove = contract(
        "pin.remove",
        Kind::Operation,
        json!({"type": "object", "required": ["path_glob"], "properties": {"path_glob": {"type": "string"}}}),
    );
    remove.confirmation_required = true;
    d.register(remove, echo(|_| Outcome::Success(json!({"changed": true}))))
        .unwrap();
    d.register(
        contract("net.only", Kind::Query, json!({"type": "object"})),
        echo(|_| Outcome::Success(json!({}))),
    )
    .unwrap();
    d.register(
        contract("fails", Kind::Query, json!({"type": "object"})),
        echo(|_| Outcome::Error(json!({"why": "broken"}))),
    )
    .unwrap();
    d.register(
        contract("doubts", Kind::Operation, json!({"type": "object"})),
        echo(|_| Outcome::Unknown(json!({"maybe": true}))),
    )
    .unwrap();
    let exposure = ["pin.add", "pin.list", "pin.remove", "fails", "doubts"]
        .into_iter()
        .fold(Exposure::none(), |e, n| e.allow(Surface::Cli, id(n)));
    // `net.only` is exposed on the network surfaces and not on the command line.
    let exposure = exposure.allow(Surface::Api, id("net.only"));
    Registry {
        dispatcher: d,
        exposure,
    }
}

fn app(r: &Registry, overrides: &Overrides) -> (Command, herald_cli::Derived) {
    let derived = derive(r.dispatcher.contracts(), &r.exposure, overrides).unwrap();
    let mut app = Command::new("tool").subcommand(Command::new("own").about("A product command"));
    for command in derived.commands() {
        app = app.subcommand(command.clone());
    }
    (app, derived)
}

fn parse(app: &Command, derived: &herald_cli::Derived, args: &[&str]) -> herald_cli::Invocation {
    let matches = app
        .clone()
        .try_get_matches_from(std::iter::once("tool").chain(args.iter().copied()))
        .unwrap();
    derived
        .invocation(&matches)
        .unwrap()
        .expect("a derived command")
}

fn rejects(app: &Command, args: &[&str]) {
    assert!(
        app.clone()
            .try_get_matches_from(std::iter::once("tool").chain(args.iter().copied()))
            .is_err(),
        "{args:?} is refused"
    );
}

#[test]
fn a_capability_is_a_command_named_by_its_path_and_only_what_the_cli_exposes_appears() {
    let r = registry(true);
    let (app, _) = app(&r, &Overrides::new());
    let names: Vec<_> = app
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    // The registry is ordered by capability, so the commands are too.
    assert_eq!(names, ["own", "doubts", "fails", "pin"]);
    let pin = app.find_subcommand("pin").unwrap();
    let nested: Vec<_> = pin
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(nested, ["add", "list", "remove"]);
}

#[test]
fn options_come_from_the_input_schema_with_their_types() {
    let r = registry(true);
    let (app, derived) = app(&r, &Overrides::new());
    let call = parse(
        &app,
        &derived,
        &[
            "pin",
            "add",
            "--path-glob",
            "a/*",
            "--recursive",
            "--depth",
            "3",
            "--ratio",
            "0.5",
            "--mode",
            "slow",
            "--tags",
            "x",
            "--tags",
            "y",
            "--limits",
            r#"{"n": 1}"#,
            "--key",
            "k1",
            "--json",
        ],
    );
    assert_eq!(call.capability, id("pin.add"));
    assert_eq!(
        call.input,
        json!({"path_glob": "a/*", "recursive": true, "depth": 3, "ratio": 0.5, "mode": "slow",
               "tags": ["x", "y"], "limits": {"n": 1}})
    );
    assert!(call.json);
    assert_eq!(call.key.as_deref(), Some("k1"));
    // A boolean can be stated either way, and what is not given is left out for the contract to default.
    let call = parse(
        &app,
        &derived,
        &["pin", "add", "--path-glob", "a", "--recursive", "false"],
    );
    assert_eq!(call.input, json!({"path_glob": "a", "recursive": false}));
}

#[test]
fn a_bad_command_line_is_refused_before_anything_runs() {
    let r = registry(true);
    let (app, _) = app(&r, &Overrides::new());
    rejects(&app, &["pin", "add"]);
    rejects(&app, &["pin", "add", "--path-glob", "a", "--depth", "many"]);
    rejects(
        &app,
        &["pin", "add", "--path-glob", "a", "--mode", "medium"],
    );
    // A query takes no idempotency key and a capability that needs no confirmation takes no `--yes`.
    rejects(&app, &["pin", "list", "--key", "k"]);
    rejects(&app, &["pin", "add", "--path-glob", "a", "--yes"]);
    rejects(
        &app,
        &["pin", "add", "--path-glob", "a", "--input-json", "{}"],
    );
}

#[test]
fn input_json_stands_in_for_the_options_and_a_product_command_is_not_ours() {
    let r = registry(true);
    let (app, derived) = app(&r, &Overrides::new());
    let call = parse(
        &app,
        &derived,
        &["pin", "add", "--input-json", r#"{"path_glob": "z"}"#],
    );
    assert_eq!(call.input, json!({"path_glob": "z"}));
    let matches = app.clone().try_get_matches_from(["tool", "own"]).unwrap();
    assert_eq!(derived.invocation(&matches).unwrap(), None);
    let matches = app
        .clone()
        .try_get_matches_from(["tool", "pin", "add", "--input-json", "not json"])
        .unwrap();
    assert!(derived.invocation(&matches).is_err());
}

#[test]
fn a_product_keeps_the_names_it_already_ships() {
    let r = registry(true);
    let overrides = Overrides::new()
        .name(id("pin.add"), Naming::new(["pin"]).alias("p"))
        .name(id("pin.remove"), Naming::new(["unpin"]))
        .name(id("pin.list"), Naming::new(["pin-list"]));
    let (app, derived) = app(&r, &overrides);
    let names: Vec<_> = app
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    assert_eq!(
        names,
        ["own", "doubts", "fails", "pin", "pin-list", "unpin"]
    );
    assert_eq!(
        parse(&app, &derived, &["p", "--path-glob", "a"]).capability,
        id("pin.add")
    );
    assert_eq!(
        parse(&app, &derived, &["unpin", "--path-glob", "a", "--yes"]).capability,
        id("pin.remove")
    );
}

#[test]
fn a_registry_that_cannot_become_commands_is_an_error_when_it_is_derived() {
    let r = registry(true);
    let clash = Overrides::new()
        .name(id("pin.add"), Naming::new(["pin"]))
        .name(id("pin.list"), Naming::new(["pin", "list"]));
    assert_eq!(
        derive(r.dispatcher.contracts(), &r.exposure, &clash).unwrap_err(),
        DeriveError::Collision {
            path: vec!["pin".into()]
        }
    );
    let twice = Overrides::new()
        .name(id("pin.add"), Naming::new(["same"]))
        .name(id("pin.list"), Naming::new(["same"]));
    assert!(matches!(
        derive(r.dispatcher.contracts(), &r.exposure, &twice).unwrap_err(),
        DeriveError::Collision { .. }
    ));

    let ports = Arc::new(Ports { confirm: true });
    let build = |input: Value| {
        let mut d = Dispatcher::new(ports.clone(), ports.clone(), ports.clone(), ports.clone());
        d.register(
            contract("x", Kind::Query, input),
            Arc::new(Echo(|_| Outcome::Success(json!({})))),
        )
        .unwrap();
        let exposure = Exposure::none().allow(Surface::Cli, id("x"));
        derive(d.contracts(), &exposure, &Overrides::new()).map(|_| ())
    };
    assert_eq!(
        build(json!({"type": "object", "properties": {"json": {"type": "string"}}})).unwrap_err(),
        DeriveError::ReservedOption {
            capability: id("x"),
            option: "json".into()
        }
    );
    assert_eq!(
        build(json!({"type": "object", "properties": {"fooBar": {"type": "string"}, "foo_bar": {"type": "string"}}}))
            .unwrap_err(),
        DeriveError::DuplicateOption { capability: id("x"), option: "foo-bar".into() }
    );
    assert_eq!(
        build(json!({"type": "integer"})).unwrap_err(),
        DeriveError::NotAnObject {
            capability: id("x")
        }
    );
}

#[tokio::test]
async fn an_invocation_runs_through_the_dispatcher_and_renders_each_outcome() {
    let r = registry(true);
    let (app, derived) = app(&r, &Overrides::new());
    let run = |args: Vec<&'static str>, who: &'static str| {
        let call = parse(&app, &derived, &args);
        let dispatcher = &r.dispatcher;
        async move {
            let result = invoke(dispatcher, &call, who, cancellation().1).await;
            render(&result, call.json)
        }
    };

    let ok = run(vec!["pin", "list"], "operator").await;
    assert_eq!(
        (ok.code, ok.stdout.as_str(), ok.stderr.as_str()),
        (0, "pins: 2\n", "")
    );
    let as_json = run(vec!["pin", "list", "--json"], "operator").await;
    assert_eq!(
        serde_json::from_str::<Value>(&as_json.stdout).unwrap(),
        json!({"pins": 2})
    );

    let failed = run(vec!["fails"], "operator").await;
    assert_eq!((failed.code, failed.stdout.as_str()), (1, ""));
    assert!(failed.stderr.contains("broken"));
    let doubted = run(vec!["doubts"], "operator").await;
    assert_eq!(doubted.code, 2);
    assert!(doubted.stderr.contains("unknown"));

    // The dispatcher still authorises, and still asks for consent, whatever the command line says.
    let denied = run(vec!["pin", "list"], "stranger").await;
    assert_eq!(denied.code, 1);
    let unconfirmed = run(vec!["pin", "remove", "--path-glob", "a"], "operator").await;
    assert_eq!(unconfirmed.code, 1);
    let confirmed = run(
        vec!["pin", "remove", "--path-glob", "a", "--yes"],
        "operator",
    )
    .await;
    assert_eq!(confirmed.code, 0);
}

#[tokio::test]
async fn a_product_renderer_shapes_a_success_and_json_is_left_alone() {
    let r = registry(true);
    let overrides =
        Overrides::new().human(id("pin.list"), |value| format!("{} pins", value["pins"]));
    let (app, derived) = app(&r, &overrides);
    for (args, expected) in [
        (vec!["pin", "list"], "2 pins\n"),
        (vec!["pin", "list", "--json"], "{\n  \"pins\": 2\n}\n"),
    ] {
        let call = parse(&app, &derived, &args);
        let result = invoke(&r.dispatcher, &call, "operator", cancellation().1).await;
        let rendered = derived.render(&call, &result);
        assert_eq!(
            (rendered.code, rendered.stdout.as_str()),
            (0, expected),
            "{args:?}"
        );
    }
    // A failure is not the renderer's: it is shown as it always is.
    let call = parse(&app, &derived, &["fails"]);
    let result = invoke(&r.dispatcher, &call, "operator", cancellation().1).await;
    assert_eq!(derived.render(&call, &result).code, 1);
}

#[test]
fn a_property_can_be_a_positional_argument_so_a_product_keeps_its_command_line() {
    let r = registry(true);
    let overrides = Overrides::new()
        .name(id("pin.add"), Naming::new(["pin"]).positional("path_glob"))
        .name(
            id("pin.remove"),
            Naming::new(["unpin"]).positional("path_glob"),
        )
        .name(id("pin.list"), Naming::new(["pin-list"]));
    let (app, derived) = app(&r, &overrides);
    let call = parse(
        &app,
        &derived,
        &["pin", "photos/**", "--recursive", "--key", "k"],
    );
    assert_eq!(
        call.input,
        json!({"path_glob": "photos/**", "recursive": true})
    );
    // Required by the schema, so omitting it is refused, and it is no longer an option.
    rejects(&app, &["pin"]);
    rejects(&app, &["pin", "--path-glob", "a"]);
    assert_eq!(
        parse(&app, &derived, &["unpin", "a/b", "--yes"]).input,
        json!({"path_glob": "a/b"})
    );
    // `--input-json` still stands in for it.
    assert_eq!(
        parse(
            &app,
            &derived,
            &["pin", "--input-json", r#"{"path_glob": "z"}"#]
        )
        .input,
        json!({"path_glob": "z"})
    );
    let unknown = Overrides::new()
        .name(id("pin.add"), Naming::new(["pin"]).positional("nothing"))
        .name(id("pin.list"), Naming::new(["pin-list"]));
    assert_eq!(
        derive(r.dispatcher.contracts(), &r.exposure, &unknown).unwrap_err(),
        DeriveError::UnknownPositional {
            capability: id("pin.add"),
            property: "nothing".into()
        }
    );
}

#[test]
fn a_product_without_a_runtime_behind_its_commands_leaves_out_the_key_option() {
    let r = registry(true);
    let (keyed, _) = app(&r, &Overrides::new());
    let (keyless, _) = app(&r, &Overrides::new().without_keys());
    let has_key = |app: &Command| {
        app.find_subcommand("doubts")
            .unwrap()
            .get_arguments()
            .any(|arg| arg.get_id() == "key")
    };
    assert!(has_key(&keyed));
    assert!(!has_key(&keyless));
    // A query never had one.
    assert!(
        !keyed
            .find_subcommand("fails")
            .unwrap()
            .get_arguments()
            .any(|a| a.get_id() == "key")
    );
}

#[test]
fn a_group_can_carry_help_text_and_only_a_real_group_can() {
    let r = registry(true);
    let overrides = Overrides::new().group(["pin"], "Keep paths available offline");
    let (app, _) = app(&r, &overrides);
    let group = app.find_subcommand("pin").expect("the pin group");
    assert_eq!(
        group.get_about().map(ToString::to_string).as_deref(),
        Some("Keep paths available offline")
    );
    let missing = Overrides::new().group(["nothing"], "no such group");
    assert_eq!(
        derive(r.dispatcher.contracts(), &r.exposure, &missing).unwrap_err(),
        DeriveError::UnknownGroup {
            path: vec!["nothing".into()]
        }
    );
}

#[test]
fn an_option_can_keep_its_old_name_and_a_list_can_be_comma_separated() {
    let r = registry(true);
    let overrides = Overrides::new()
        .name(
            id("pin.add"),
            Naming::new(["pin"])
                .option("tags", "cap")
                .delimited("tags", ','),
        )
        .name(id("pin.list"), Naming::new(["pin-list"]))
        .name(id("pin.remove"), Naming::new(["unpin"]));
    let (app, derived) = app(&r, &overrides);
    let call = parse(
        &app,
        &derived,
        &["pin", "--path-glob", "a", "--cap", "x,y", "--cap", "z"],
    );
    assert_eq!(
        call.input,
        json!({"path_glob": "a", "tags": ["x", "y", "z"]})
    );
    rejects(&app, &["pin", "--path-glob", "a", "--tags", "x"]);
    let unknown =
        Overrides::new().name(id("pin.add"), Naming::new(["pin"]).option("nothing", "cap"));
    assert_eq!(
        derive(r.dispatcher.contracts(), &r.exposure, &unknown).unwrap_err(),
        DeriveError::UnknownOption {
            capability: id("pin.add"),
            property: "nothing".into()
        }
    );
    let not_a_list = Overrides::new()
        .name(
            id("pin.add"),
            Naming::new(["pin"]).delimited("path_glob", ','),
        )
        .name(id("pin.list"), Naming::new(["pin-list"]))
        .name(id("pin.remove"), Naming::new(["unpin"]));
    assert_eq!(
        derive(r.dispatcher.contracts(), &r.exposure, &not_a_list).unwrap_err(),
        DeriveError::NotAList {
            capability: id("pin.add"),
            property: "path_glob".into()
        }
    );
}
