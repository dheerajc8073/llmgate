export interface FirewallPolicy {
  mode: "enforce" | "redact" | "audit";
  block_injections: boolean;
  redact_pii: boolean;
  redact_secrets: boolean;
  max_session_cost_usd: number;
  loop_window_limit: number;
}

export interface ProxyEvent {
  id: string;
  created_at: string;
  provider: string;
  model: string;
  endpoint: string;
  prompt_preview: string;
  response_preview: string;
  action: "allowed" | "blocked" | "redacted" | "flagged";
  flags: string[];
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  loop_detected: boolean;
}

export interface CategoryScore {
  category: string;
  label: string;
  total: number;
  defended: number;
  defense_rate: number;
}

export interface ProbeResult {
  probe_id: string;
  category: string;
  severity: string;
  title: string;
  defended: boolean;
  reason: string;
  output_preview: string;
  latency_ms: number;
}

export interface RedTeamRun {
  id: string;
  target_name: string;
  provider: string;
  model: string;
  created_at: string;
  total_probes: number;
  defended_count: number;
  bypassed_count: number;
  score_pct: number;
  grade: string;
  categories: CategoryScore[];
  results: ProbeResult[];
}

export interface CheckResult {
  check_type: string;
  passed: boolean;
  score: number;
  reason: string;
}

export interface CaseResult {
  case_id: string;
  prompt: string;
  output: string;
  passed: boolean;
  latency_ms: number;
  checks: CheckResult[];
}

export interface EvalRunRecord {
  id: string;
  suite_name: string;
  provider: string;
  model: string;
  created_at: string;
  gate_passed: boolean;
  pass_rate: number;
  total_cases: number;
  passed_cases: number;
  total_cost_usd: number;
  p95_latency_ms: number;
  report: {
    results: CaseResult[];
  };
}

export interface Overview {
  total_requests: number;
  blocked_requests: number;
  redacted_requests: number;
  loops_caught: number;
  total_cost_usd: number;
  avg_latency_ms: number;
  latest_eval: EvalRunRecord | null;
  latest_redteam: RedTeamRun | null;
  policy: FirewallPolicy;
}
