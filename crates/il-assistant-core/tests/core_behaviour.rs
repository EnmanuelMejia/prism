//! Behaviour tests for `il-assistant-core` (Lane L-26).
//! The provider used here is a *scripted double*: it returns canned
//! messages written in this file. No real model is involved anywhere.

use il_assistant_core::*;
use std::cell::RefCell;
use std::collections::VecDeque;

/// Local alias so the crate's `Result<T>` alias (AssistantError) does not
/// shadow the two-parameter std result in provider/executor signatures.
type R<T, E> = std::result::Result<T, E>;

fn msg(id: &str, role: Role, text: &str) -> Message {
    Message::text(id, role, text)
}

fn conv_with(messages: Vec<Message>) -> Conversation {
    let mut c = Conversation::new("c1", "owner", 1000);
    c.messages = messages;
    c
}

// --- context assembly -------------------------------------------------------

#[test]
fn context_eviction_respects_budget_and_keeps_system() {
    let system = msg("s", Role::System, "You are Prism, a careful assistant.");
    let old_user = msg("u1", Role::User, "an old question that should be evicted first");
    let old_asst = msg("a1", Role::Assistant, "an old answer that should also be evicted");
    let new_user = msg("u2", Role::User, "latest question");
    let sys_cost = estimate_tokens(&system);
    let new_cost = estimate_tokens(&new_user);
    // Budget fits exactly the system message + the newest message.
    let budget = sys_cost + new_cost;
    let conv = conv_with(vec![system.clone(), old_user, old_asst, new_user.clone()]);
    let out = assemble(&conv, budget);
    assert_eq!(out.first().map(|m| m.id.as_str()), Some("s"), "system must be first");
    assert!(out.iter().all(|m| m.id != "u1" && m.id != "a1"), "old messages must be evicted: {out:?}");
    assert_eq!(out.last().map(|m| m.id.as_str()), Some("u2"));
    let total: usize = out.iter().map(estimate_tokens).sum();
    assert!(total <= budget, "assembled cost {total} exceeds budget {budget}");
    // System is never evicted, even with a zero budget.
    let out0 = assemble(&conv, 0);
    assert_eq!(out0.len(), 1);
    assert_eq!(out0[0].role, Role::System);
}

#[test]
fn tool_pair_eviction_is_atomic() {
    let system = msg("s", Role::System, "sys");
    let u_old = msg("u1", Role::User, "first user message with some length to it");
    let call_msg = Message::new(
        "a-call",
        Role::Assistant,
        vec![ContentPart::ToolCall { id: "call-1".into(), name: "lookup".into(), args_json: "{\"q\":\"x\"}".into() }],
    );
    let result_msg = Message::new(
        "t1",
        Role::Tool,
        vec![ContentPart::ToolResult { call_id: "call-1".into(), content: "the lookup result body".into(), is_error: false }],
    );
    let u_new = msg("u2", Role::User, "newest");
    let conv = conv_with(vec![system, u_old, call_msg, result_msg, u_new.clone()]);
    // Try every budget: the invariant must hold for all of them —
    // never a result without its call, never a call without its result.
    for budget in 0..200usize {
        let out = assemble(&conv, budget);
        let has_call = out.iter().any(|m| m.id == "a-call");
        let has_result = out.iter().any(|m| m.id == "t1");
        assert_eq!(has_call, has_result, "budget {budget}: pair split in {out:?}");
    }
    // A budget fitting system + newest + the result alone (but not the
    // whole pair) must evict the whole pair, not keep the orphan result.
    let sys_cost = estimate_tokens(&msg("s", Role::System, "sys"));
    let new_cost = estimate_tokens(&u_new);
    let res_cost = estimate_tokens(&Message::new(
        "t1",
        Role::Tool,
        vec![ContentPart::ToolResult { call_id: "call-1".into(), content: "the lookup result body".into(), is_error: false }],
    ));
    let out = assemble(&conv, sys_cost + new_cost + res_cost);
    assert!(!out.iter().any(|m| m.id == "t1"), "orphan result kept: {out:?}");
    assert!(!out.iter().any(|m| m.id == "a-call"));
    // An orphan result stored in the conversation is never emitted.
    let orphan = conv_with(vec![
        msg("s", Role::System, "sys"),
        Message::new("tX", Role::Tool, vec![ContentPart::ToolResult { call_id: "nope".into(), content: "x".into(), is_error: false }]),
        msg("u", Role::User, "hi"),
    ]);
    let out = assemble(&orphan, 10_000);
    assert!(!out.iter().any(|m| m.id == "tX"), "orphan emitted: {out:?}");
}

#[test]
fn token_estimator_deterministic() {
    let m = msg("m", Role::User, "hello world, hello tokens");
    let a = estimate_tokens(&m);
    let b = estimate_tokens(&m);
    assert_eq!(a, b);
    // chars/4 heuristic, ceiling: 25 chars -> 7.
    assert_eq!(estimate_text_tokens("hello world, hello tokens"), 7);
    assert_eq!(estimate_text_tokens(""), 0);
    assert_eq!(estimate_text_tokens("abcd"), 1);
    assert_eq!(estimate_text_tokens("abcde"), 2);
    // Same text in a fresh message estimates identically.
    assert_eq!(estimate_tokens(&msg("other-id", Role::User, "hello world, hello tokens")), a);
}

// --- tool registry ----------------------------------------------------------

#[test]
fn tool_registry_duplicate_rejected() {
    let mut reg = ToolRegistry::new();
    let def = ToolDef { name: "lookup".into(), description: "look things up".into(), params_schema_json: "{}".into() };
    reg.register(def.clone()).unwrap();
    let dup = ToolDef { name: "lookup".into(), description: "impostor".into(), params_schema_json: "{}".into() };
    assert_eq!(reg.register(dup), Err(AssistantError::DuplicateTool("lookup".into())));
    // The original definition is untouched.
    assert_eq!(reg.get("lookup").unwrap().description, "look things up");
    assert_eq!(reg.defs().len(), 1);
}

// --- scripted provider + toy executor ----------------------------------------

struct ScriptedProvider {
    responses: RefCell<VecDeque<R<CompletionResponse, ProviderError>>>,
    requests: RefCell<Vec<CompletionRequest>>,
}

impl ScriptedProvider {
    fn new(responses: Vec<R<CompletionResponse, ProviderError>>) -> ScriptedProvider {
        ScriptedProvider { responses: RefCell::new(responses.into()), requests: RefCell::new(Vec::new()) }
    }
}

impl ModelProvider for ScriptedProvider {
    fn complete(&self, req: &CompletionRequest) -> R<CompletionResponse, ProviderError> {
        self.requests.borrow_mut().push(req.clone());
        self.responses.borrow_mut().pop_front().expect("script exhausted")
    }
}

fn resp(message: Message) -> R<CompletionResponse, ProviderError> {
    Ok(CompletionResponse { message, model_id: "scripted-double".into() })
}

struct ToyExecutor {
    calls: RefCell<Vec<(String, String)>>,
    fail_with: Option<String>,
}

impl ToyExecutor {
    fn ok() -> ToyExecutor {
        ToyExecutor { calls: RefCell::new(Vec::new()), fail_with: None }
    }
    fn failing(error: &str) -> ToyExecutor {
        ToyExecutor { calls: RefCell::new(Vec::new()), fail_with: Some(error.into()) }
    }
}

impl ToolExecutor for ToyExecutor {
    fn execute(&self, name: &str, args_json: &str) -> R<String, String> {
        self.calls.borrow_mut().push((name.into(), args_json.into()));
        match &self.fail_with {
            Some(e) => Err(e.clone()),
            None => Ok(format!("toy-result for {name}")),
        }
    }
}

fn registry_with_lookup() -> ToolRegistry {
    let mut reg = ToolRegistry::new();
    reg.register(ToolDef { name: "lookup".into(), description: "look".into(), params_schema_json: "{}".into() }).unwrap();
    reg
}

fn fresh_conv() -> Conversation {
    let mut c = Conversation::new("c1", "owner", 1000);
    c.push(msg("s", Role::System, "sys"), 1000);
    c.push(msg("u", Role::User, "question?"), 1000);
    c
}

#[allow(clippy::too_many_arguments)]
fn drive(
    provider: &ScriptedProvider,
    conv: &mut Conversation,
    exec: &ToyExecutor,
    max_steps: usize,
) -> TurnOutcome {
    run_turn(
        provider,
        conv,
        &registry_with_lookup(),
        exec,
        "scripted-double",
        0.5,
        256,
        AssistantMode::Fast,
        WebSearchPolicy::off(),
        10_000,
        max_steps,
        2000,
    )
}

#[test]
fn run_turn_completes_after_tool_round_trip() {
    let call = Message::new(
        "a1",
        Role::Assistant,
        vec![ContentPart::ToolCall { id: "call-1".into(), name: "lookup".into(), args_json: "{\"q\":1}".into() }],
    );
    let provider = ScriptedProvider::new(vec![resp(call), resp(msg("a2", Role::Assistant, "final answer"))]);
    let exec = ToyExecutor::ok();
    let mut conv = fresh_conv();
    let outcome = drive(&provider, &mut conv, &exec, 5);
    assert_eq!(outcome, TurnOutcome::Completed { answer: "final answer".into(), steps: 2 });
    // The executor ran exactly once, with the call's name + raw args.
    assert_eq!(exec.calls.borrow().clone(), vec![("lookup".to_string(), "{\"q\":1}".to_string())]);
    // Transcript: system, user, assistant(call), tool(result), assistant(final).
    let roles: Vec<Role> = conv.messages.iter().map(|m| m.role).collect();
    assert_eq!(roles, vec![Role::System, Role::User, Role::Assistant, Role::Tool, Role::Assistant]);
    match &conv.messages[3].content[0] {
        ContentPart::ToolResult { call_id, content, is_error } => {
            assert_eq!(call_id, "call-1");
            assert_eq!(content, "toy-result for lookup");
            assert!(!is_error);
        }
        other => panic!("expected tool result, got {other:?}"),
    }
    // The second provider request carried the tool result in context,
    // and carried caller-supplied generation params untouched.
    let reqs = provider.requests.borrow();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[1].messages.iter().any(|m| m.role == Role::Tool));
    assert_eq!(reqs[0].temperature, 0.5);
    assert_eq!(reqs[0].max_tokens, 256);
    assert_eq!(reqs[0].model_id, "scripted-double");
    assert!(!reqs[0].web_search.enabled, "web search must default OFF (A-3)");
}

#[test]
fn run_turn_max_steps_typed_outcome() {
    // Provider always asks for another tool call: never a final answer.
    let mk = |id: &str| {
        resp(Message::new(
            id,
            Role::Assistant,
            vec![ContentPart::ToolCall { id: format!("{id}-call"), name: "lookup".into(), args_json: "{}".into() }],
        ))
    };
    let provider = ScriptedProvider::new(vec![mk("a1"), mk("a2"), mk("a3"), mk("a4")]);
    let exec = ToyExecutor::ok();
    let mut conv = fresh_conv();
    let outcome = drive(&provider, &mut conv, &exec, 3);
    assert_eq!(outcome, TurnOutcome::MaxStepsExhausted { steps: 3 });
    assert_eq!(provider.requests.borrow().len(), 3, "driver must stop at max_steps");
}

#[test]
fn run_turn_tool_error_policy() {
    // Policy: first identical failure is fed back; the second identical
    // failure stops the turn with a typed outcome.
    let mk = |id: &str| {
        resp(Message::new(
            id,
            Role::Assistant,
            vec![ContentPart::ToolCall { id: format!("{id}-call"), name: "lookup".into(), args_json: "{\"q\":1}".into() }],
        ))
    };
    let provider = ScriptedProvider::new(vec![mk("a1"), mk("a2"), mk("a3")]);
    let exec = ToyExecutor::failing("boom");
    let mut conv = fresh_conv();
    let outcome = drive(&provider, &mut conv, &exec, 10);
    assert_eq!(
        outcome,
        TurnOutcome::ToolErrorStopped { tool_name: "lookup".into(), error: "boom".into(), steps: 2 }
    );
    // Executor was tried twice (initial + one fed-back retry), not forever.
    assert_eq!(exec.calls.borrow().len(), 2);
    // Both failures are in the transcript as error results.
    let errors = conv
        .messages
        .iter()
        .flat_map(|m| m.content.iter())
        .filter(|p| matches!(p, ContentPart::ToolResult { is_error: true, .. }))
        .count();
    assert_eq!(errors, 2);
}

// --- prompt builder -----------------------------------------------------------

#[test]
fn prompt_builder_deterministic_order() {
    // Same parts, different call interleavings -> identical prompt.
    let a = SystemPromptBuilder::new()
        .persona("You are Prism.")
        .instruction("Be concise.")
        .conversation_override("Use metric units.")
        .instruction("Cite sources.")
        .build();
    let b = SystemPromptBuilder::new()
        .conversation_override("Use metric units.")
        .instruction("Be concise.")
        .persona("You are Prism.")
        .instruction("Cite sources.")
        .build();
    assert_eq!(a, b);
    let rendered = a.render();
    assert_eq!(rendered, b.render());
    // Section order: persona < instructions (insertion order) < overrides.
    let persona_at = rendered.find("You are Prism.").unwrap();
    let concise_at = rendered.find("Be concise.").unwrap();
    let cite_at = rendered.find("Cite sources.").unwrap();
    let metric_at = rendered.find("Use metric units.").unwrap();
    assert!(persona_at < concise_at && concise_at < cite_at && cite_at < metric_at, "{rendered}");
    // Building again from the same parts renders byte-identically.
    assert_eq!(rendered, a.render());
    assert_eq!(a.to_message("s").role, Role::System);
}

// --- provider seam --------------------------------------------------------------

#[test]
fn notwired_provider_is_the_production_default() {
    let provider = production_provider();
    let req = CompletionRequest {
        model_id: "any".into(),
        messages: vec![msg("u", Role::User, "hi")],
        tools: vec![],
        temperature: 0.0,
        max_tokens: 16,
        mode: AssistantMode::Fast,
        web_search: WebSearchPolicy::off(),
    };
    assert_eq!(provider.complete(&req), Err(ProviderError::NotWired));
    // And a turn driven by the production provider ends typed, not fabricated.
    let exec = ToyExecutor::ok();
    let mut conv = fresh_conv();
    let outcome = run_turn(
        &provider,
        &mut conv,
        &ToolRegistry::new(),
        &exec,
        "any",
        0.0,
        16,
        AssistantMode::Fast,
        WebSearchPolicy::off(),
        10_000,
        3,
        2000,
    );
    assert_eq!(outcome, TurnOutcome::ProviderFailed { error: ProviderError::NotWired, steps: 1 });
}

// --- spec-row data defaults -----------------------------------------------------

#[test]
fn spec_row_data_defaults() {
    // A-2: guest/free retention figure from the spec.
    assert_eq!(RetentionPolicy::spec_defaults().guest_retention_days, 7);
    // A-3: web search OFF by default.
    assert!(!WebSearchPolicy::default().enabled);
    // A-6 data model constructs with owner scoping.
    let project = Project { id: "p1".into(), owner: "owner".into(), name: "Research".into(), created_at: 1 };
    assert_eq!(project.owner, "owner");
    let custom = CustomAssistant {
        id: "ca1".into(),
        owner: "owner".into(),
        name: "Tutor".into(),
        persona: "Teach.".into(),
        instructions: vec!["Step by step.".into()],
    };
    assert_eq!(custom.instructions.len(), 1);
    // A-4: attachment parts are references only.
    let part = ContentPart::AttachmentRef { blob_ref: "blob:abc".into(), mime: "application/pdf".into() };
    let m = Message::new("m", Role::User, vec![part]);
    assert_eq!(m.plain_text(), "");
}
