// Fixed facts about the engine: its layers, its agents and what each one does,
// and the model providers it can use. Findings, history and status always come
// from the engine at run time (see store.ts and adapter.ts).

/** Mirrors LAYERS in argus/layers.py, outermost first. */
export const LAYER_NAME: Record<string, string> = {
  app: "Running app", source: "Source code", deps: "Dependencies", models: "AI models",
  container: "Container", pipeline: "Pipeline", tools: "Editor and AI setup",
};
export const LAYER_ORDER = ["app", "source", "deps", "models", "container", "pipeline", "tools"];

/** What reading each layer involves, for the New scan screen. */
export const LAYER_WORK: [ids: string, name: string, text: string][] = [
  ["source", "Source code", "Unsafe patterns in the code, and secrets left in it or in the git history."],
  ["deps", "Dependencies", "Known holes, malware, made-up package names, and licences you don’t allow."],
  ["container", "Container and pipeline", "Dockerfiles, infrastructure files and GitHub Actions that give too much away."],
  ["tools", "AI models and setup", "Model files that run code when loaded, and editor or assistant files that run on their own."],
];

/** Mirrors AGENT_REGISTRY in argus/llm/orchestrator.py, plus ReconBot, which
 *  always runs first. Grouped by what they go after; the order is only for
 *  reading, since the engine decides the order they run in. */
export const AGENT_GROUPS: string[][] = [
  ["ReconBot", "CrawlerBot", "Fuzzer"],
  ["Injector", "SSTIProber", "XSSHunter", "DomXSSHunter", "SSRFProber", "FileAttacker"],
  ["AuthBreaker", "IDORHunter", "AuthzTester", "CSRFHunter", "RaceCondition", "BusinessLogicAgent"],
  ["GraphQLAgent", "WebSocketAgent", "HeaderPoker", "DataExposure"],
  ["PromptInjectionAgent", "MCPSecurityAgent"],
];
export const AGENTS: string[] = AGENT_GROUPS.flat();

/** The order the engine runs them in when left to itself (_DEFAULT_ORDER, after
 *  ReconBot). A chosen few keep that order: it maps first and fuzzes last. */
export const RUN_ORDER = [
  "ReconBot", "CrawlerBot", "Injector", "SSTIProber", "AuthBreaker", "IDORHunter", "AuthzTester", "XSSHunter", "DomXSSHunter",
  "SSRFProber", "HeaderPoker", "CSRFHunter", "FileAttacker", "GraphQLAgent", "WebSocketAgent", "MCPSecurityAgent",
  "PromptInjectionAgent", "BusinessLogicAgent", "DataExposure", "Fuzzer", "RaceCondition",
];
/** Needs a browser the engine can drive, so it only runs when asked for. */
export const OPTIONAL_AGENT = "DomXSSHunter";

export const ROLE: Record<string, string> = {
  ReconBot: "Maps every route first",
  CrawlerBot: "Files left behind",
  Fuzzer: "Throws odd values in",
  Injector: "SQL and shell commands",
  SSTIProber: "Template injection",
  XSSHunter: "Injected scripts",
  DomXSSHunter: "XSS in a real browser",
  SSRFProber: "Internal requests",
  FileAttacker: "Files it shouldn’t read",
  AuthBreaker: "Logins and tokens",
  IDORHunter: "Other people’s records",
  AuthzTester: "Other people’s actions",
  CSRFHunter: "Forged requests",
  RaceCondition: "Two things at once",
  BusinessLogicAgent: "Rules that can be bent",
  GraphQLAgent: "Open schemas",
  WebSocketAgent: "Hijacked sockets",
  HeaderPoker: "Headers and CORS",
  DataExposure: "Replies that overshare",
  PromptInjectionAgent: "Tricked chatbots",
  MCPSecurityAgent: "Exposed AI tools",
};

/** Agent names without the word every other tool also uses. */
export const shortAgent = (n: string): string => n.replace(/Agent$/, "");

/** Ids match argus/config.py's ALL_PROVIDERS. */
export const PROVIDERS = [
  { id: "local", name: "This computer", note: "Runs in Ollama on this machine. Nothing leaves it." },
  { id: "groq", name: "Groq", note: "Sends the code it reads to Groq." },
  { id: "gemini", name: "Gemini", note: "Sends the code it reads to Google." },
  { id: "claude", name: "Claude", note: "Sends the code it reads to Anthropic." },
  { id: "openrouter", name: "OpenRouter", note: "Sends the code it reads to the model you route to." },
];

/** What the engine's --depth presets do (argus/pipeline.py apply_depth). */
export const DEPTHS = [
  { id: "quick", name: "Quick", note: "Fixed checks only. No model is asked." },
  { id: "standard", name: "Standard", note: "A model then weighs each finding. It can confirm it, rescore it or set it aside." },
  { id: "deep", name: "Deep", note: "The model also reads the riskiest files whole and follows input to where it lands." },
] as const;
export type Depth = (typeof DEPTHS)[number]["id"];
