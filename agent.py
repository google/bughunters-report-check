# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import asyncio
import json
import os
import sys
import time
from typing import List, Optional

from absl import app
from absl import flags
from google.adk import workflow
from google.adk.agents import llm_agent
from google.adk.agents import sequential_agent
from google.genai import types
import pydantic

# [Internal CLI removed]
# [Internal resources removed]
from google.adk.models import google_llm
from google.adk import runners

def _get_model(model_name: str, project_id: str):
  return google_llm.Gemini(model=model_name)

_RUNNER_CLS = runners.InMemoryRunner

FLAGS = flags.FLAGS
flags.DEFINE_string('report_path', None, 'Path to the report file (.txt or .md).')
flags.DEFINE_bool('json_output', False, 'Output the verdict as raw JSON.')
flags.DEFINE_string('project_id', None, 'GCP Project ID for Stubby auth.')

PRIVACY_NOTICE = (
    "--------------------------------------------------------------------------------\n"
    "PRIVACY & DATA HANDLING NOTICE:\n"
    "Running this tool transmits your report text over the network to the Google\n"
    "Gemini API using your configured API key. All requests are governed by the\n"
    "Gemini API Terms of Service (https://ai.google.dev/gemini-api/terms).\n"
    "\n"
    "If using a free-tier API key, prompts and responses may be logged and reviewed\n"
    "for model improvement. Before proceeding, ensure that all sensitive PII,\n"
    "live credentials, and session tokens are redacted from your draft report.\n"
    "--------------------------------------------------------------------------------"
)

def _load_text_resource(filename: str, fallback_content: str = "") -> str:
  """Loads a text file from runfiles or local file system."""
  try:
    runfiles_dir = os.path.dirname(os.path.abspath(__file__))
    if runfiles_dir:
      candidate_paths = [
          f"google3/third_party/py/bughunters_report_check/{filename}",
          f"third_party/py/bughunters_report_check/{filename}",
      ]
      for rel_path in candidate_paths:
        p = os.path.join(runfiles_dir, rel_path)
        if os.path.exists(p):
          with open(p, "r", encoding="utf-8") as f:
            return f.read()
  except Exception:
    pass

  base_dir = os.path.dirname(os.path.abspath(__file__))
  path = os.path.join(base_dir, filename)
  if os.path.exists(path):
    with open(path, "r", encoding="utf-8") as f:
      return f.read()

  return fallback_content


def _get_templates_path() -> Optional[str]:
  """Locates canned_responses.json"""
  candidate_paths = [
      "templates/canned_response.json",
      "templates/canned_responses.json",
  ]
  try:
    runfiles_dir = os.path.dirname(os.path.abspath(__file__))
    if runfiles_dir:
      for rel_path in candidate_paths:
        p = os.path.join(runfiles_dir, rel_path)
        if os.path.exists(p):
          return p
    for rel_path in candidate_paths:
      try:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), rel_path)
        if p and os.path.exists(p):
          return p
      except Exception:
        pass
  except Exception:
    pass

  base_dir = os.path.dirname(os.path.abspath(__file__))
  for fname in ("canned_response.json", "canned_responses.json"):
    path = os.path.join(base_dir, "templates", fname)
    if os.path.exists(path):
      return path
  return None


def _load_verdict_categories() -> List[str]:
  """Dynamically loads official VRP categories from the local canned responses file."""
  try:
    path = _get_templates_path()
    if path and os.path.exists(path):
      with open(path, "r", encoding="utf-8") as f:
        templates = json.load(f)
      categories = []
      for item in templates:
        title = item.get("title", "").strip()
        if title and title not in categories:
          categories.append(title)
      if categories:
        return categories
  except Exception:
    pass

  return [
      "Vague Description", "Missing Reproduction Steps", "Intended Behavior",
      "Verbose", "Invalid Report", "Writing Quality", "Out of Scope", "In Scope"
  ]


VERDICT_CATEGORIES = _load_verdict_categories()


class VrpVerdict(pydantic.BaseModel):
  """Strict schema for VRP triage decisions."""
  relevant_policy_sections: Optional[List[str]] = pydantic.Field(
      default=None,
      description="List of potentially applicable VRP policy articles or sections before narrowing."
  )
  evidence_match: Optional[str] = pydantic.Field(
      default=None,
      description="Connect report technical claims directly to specific retrieved policy text."
  )
  reasons_could_be_in_scope: Optional[str] = pydantic.Field(
      default=None,
      description="Explicit technical arguments for why the report could cross an in-scope security boundary or qualify for reward (countering reject-when-uncertain bias)."
  )
  reasons_could_be_out_of_scope: Optional[str] = pydantic.Field(
      default=None,
      description="Explicit technical arguments for why the issue might fall under an exclusion or work as designed."
  )
  reasoning: Optional[str] = pydantic.Field(
      default=None,
      description="Synthesizing step-by-step balancing logic comparing in-scope vs out-of-scope arguments under the Positive Impact Presumption."
  )
  in_scope: bool = pydantic.Field(description="True if the report meets VRP criteria.")
  verdict_category: str = pydantic.Field(
      description=f"One of the following official categories: {', '.join(VERDICT_CATEGORIES)}"
  )
  violated_rules: List[str] = pydantic.Field(description="List of rules violated.")
  explanation: str = pydantic.Field(
      description=(
          "Objective, internal technical rationale explaining why the report"
          " is in/out of scope based on rules. If out of scope, MUST clearly"
          " explain what the researcher can do to improve the report or what"
          " exact evidence/PoC/attack scenario is needed to make it valid."
          " Do NOT format as a customer email or greeting."
      )
  )

def _get_rules_summary() -> str:
  """Returns a concise executive summary of primary VRP program rules."""
  return _load_text_resource("rules_summary.md", "Warning: Rules summary not found.")


def get_vrp_rules(keyword: Optional[str] = None) -> str:

  """Reads VRP rule articles from the local knowledge base matching a keyword.

  For best performance and to retrieve all available program rules across every
  category in a single turn without large token overhead, call this function
  with no arguments (`keyword=None`).

  Args:
    keyword: Optional search term or program name across categories (e.g.,
      'open-source', 'ai', 'cloud', 'android', 'chrome'). If omitted, returns core policy summary.
  """
  try:
    runfiles_dir = os.path.dirname(os.path.abspath(__file__))
    subdirs_to_check = [
        "rules",
        "../bughunters/rules",  # Sibling repo strategy (flattened)
        "../bughunters/security/bughunters/articles/about/rules",  # Sibling repo strategy (full path)
        "../bughunters/security/bughunters/articles/learn/improving-your-reports",
        "../bughunters/security/bughunters/articles/learn/invalid-reports/ai-products",
        "../bughunters/security/bughunters/articles/learn/invalid-reports/invalid-attack-scenarios",
        "../bughunters/security/bughunters/articles/learn/invalid-reports/web-platform/xss",
        "../bughunters/security/bughunters/articles/learn/invalid-reports/google-products",
        "google3/security/bughunters/articles/about/rules",
        "security/bughunters/articles/about/rules",
        "google3/security/bughunters/articles/learn/improving-your-reports",
        "security/bughunters/articles/learn/improving-your-reports",
        "google3/security/bughunters/articles/learn/invalid-reports/ai-products",
        "security/bughunters/articles/learn/invalid-reports/ai-products",
        "google3/security/bughunters/articles/learn/invalid-reports/invalid-attack-scenarios",
        "security/bughunters/articles/learn/invalid-reports/invalid-attack-scenarios",
        "google3/security/bughunters/articles/learn/invalid-reports/web-platform/xss",
        "security/bughunters/articles/learn/invalid-reports/web-platform/xss",
        "google3/security/bughunters/articles/learn/invalid-reports/google-products",
        "security/bughunters/articles/learn/invalid-reports/google-products",
    ]
    if runfiles_dir:
      target_dirs = [
          os.path.join(runfiles_dir, s)
          for s in subdirs_to_check
          if os.path.exists(os.path.join(runfiles_dir, s))
      ]
    else:
      target_dirs = []
      
    if not target_dirs:
      if not FLAGS.json_output:
        print(f"[Debug] get_vrp_rules: rule dirs not found in {runfiles_dir}", flush=True)
      return "Warning: Knowledge base not found."

    clean_kw = (keyword or "").strip().lower()
    path_matches = []
    content_matches = []
    all_rules = []

    for d in target_dirs:
      for root, _, files in os.walk(d):
        for file in files:
          if file.endswith(".md"):
            file_path = os.path.join(root, file)
            with open(file_path, "r", encoding="utf-8") as f:
              content = f.read()
              rule_entry = f"--- RULE: {file} ---\n{content}"
              all_rules.append(rule_entry)
              if clean_kw:
                if clean_kw in file.lower() or clean_kw in root.lower():
                  path_matches.append(rule_entry)
                elif clean_kw in content.lower():
                  content_matches.append(rule_entry)

    if not all_rules:
      if not FLAGS.json_output:
        print(f"[Debug] get_vrp_rules: 0 rules found in {target_dirs}", flush=True)
      return "Warning: Knowledge base empty."

    if not clean_kw:
      total_len = sum(len(r) for r in all_rules)
      if total_len < 30000 or len(all_rules) <= 2:
        return _get_rules_summary() + "\n\n--- ALL PROGRAM RULES ---\n" + "\n\n".join(all_rules)
      return (
          _get_rules_summary() +
          "\n\n--- RULE ARTICLES DIRECTORY ---\n" +
          "\n".join([r.splitlines()[0] for r in all_rules]) +
          "\n\n[NOTE TO AGENT: You have received the orientation summary and rules directory. Next, call get_vrp_rules(keyword='<category>') (e.g., 'open-source', 'ai', 'cloud', 'android', 'chrome') to load the full-text policy for the candidate program before formulating your VrpVerdict.]"
      )

    if path_matches:
      matches_text = "\n\n".join(path_matches[:3])
      return _get_rules_summary() + f"\n\n--- FULL-TEXT RULES FOR '{keyword}' ---\n{matches_text}\n\n[NOTE TO AGENT: You have received the full-text rules matching '{keyword}'. You may now formulate your VrpVerdict.]"
    elif content_matches:
      matches_text = "\n\n".join(content_matches[:3])
      return _get_rules_summary() + f"\n\n--- FULL-TEXT RULES FOR '{keyword}' ---\n{matches_text}\n\n[NOTE TO AGENT: You have received the full-text rules matching '{keyword}'. You may now formulate your VrpVerdict.]"
    else:
      return (
          f"No VRP rules found matching keyword: '{keyword}'. Available"
          " categories: open-source, ai, cloud, android, chrome, google-friends,"
          " abuse, other.\n\n" + _get_rules_summary() +
          "\n\n[NOTE TO AGENT: Use the orientation summary above to formulate your VrpVerdict.]"
      )
  except Exception as e:
    return f"Error loading rules: {str(e)}"


def get_canned_responses(category_or_keyword: Optional[str] = None) -> str:
  """Reads standardized VRP reply templates from the local knowledge base.

  For best performance and to retrieve all available response templates right away,
  call this function with no argument (`category_or_keyword=None`).

  Args:
    category_or_keyword: Optional filter (e.g., 'Vague', 'Intended', 'Missing Steps', 'In Scope').
      If omitted, returns all standardized reply templates at once.
  """
  try:
    templates_path = _get_templates_path()
    if not templates_path or not os.path.exists(templates_path):
      if not FLAGS.json_output:
        print("[Debug] get_canned_responses: template file not found.", flush=True)
      return "Warning: Local reply templates file not found."

    with open(templates_path, "r", encoding="utf-8") as f:
      templates = json.load(f)

    clean_kw = (category_or_keyword or "").strip().lower()
    matches = []
    for item in templates:
      title = item.get("title", "")
      content = item.get("content", "")
      category = item.get("category", "")
      if not clean_kw or clean_kw in title.lower() or clean_kw in category.lower() or clean_kw in content.lower():
        matches.append(f"### Template: {title} ({category})\n{content}")

    if not matches:
      return f"No reply templates found matching keyword: '{category_or_keyword}'. (Do NOT issue more get_canned_responses tool calls)."
    return "\n\n---\n\n".join(matches)

  except Exception as e:
    return f"Error loading canned response templates: {str(e)}"


def _load_instructions() -> str:
  """Loads the verdict_agent_instructions.md file from runfiles or local file system."""
  fallback = """
  # ROLE
  You are a seasoned Information Security Engineer triaging VRP reports using a two-step retrieval workflow.

  # METHODOLOGY & WORKFLOW
  1. Review the policy research and full-text rules already retrieved in `{lookup_results?}`.
  2. Evaluate the security boundary against the loaded full-text rules and return your `VrpVerdict`. Do not invoke any tool calls yourself.
  """
  return _load_text_resource("verdict_agent_instructions.md", fallback)


def create_verifier_agent() -> sequential_agent.SequentialAgent:
  """Defines the VRP Verifier agent (using a sequential workflow)."""
  model_instance = _get_model("gemini-flash-latest", FLAGS.project_id)

  shared_config = types.GenerateContentConfig(
      temperature=0.0,
  )

  lookup_agent = llm_agent.Agent(
      name="vrp_lookup_agent",
      model=model_instance,
      description="Researches VRP rules and reply templates for the report.",
      instruction=_load_text_resource(
          "lookup_agent_instructions.md",
          "You are an expert VRP Policy Research Specialist. Research VRP rules and reply templates for the report."
      ),
      tools=[get_vrp_rules, get_canned_responses],
      output_key="lookup_results",
      generate_content_config=shared_config,
  )

  verdict_agent = llm_agent.Agent(
      name="vrp_verdict_agent",
      model=model_instance,
      description="Evaluates the report against retrieved rules and outputs the structured verdict.",
      instruction=_load_instructions() + "\n\nRefer to the policy research compiled in {lookup_results?} when deciding your final VrpVerdict.",
      output_schema=VrpVerdict,
      output_key="verdict",
      generate_content_config=shared_config,
  )

  return sequential_agent.SequentialAgent(
      name="vrp_verifier_agent",
      description="Monolithic entry point for local VRP verification workflow.",
      sub_agents=[lookup_agent, verdict_agent],
  )

def root_agent() -> sequential_agent.SequentialAgent:
  """Standard Orcas entry point for 'orcas repl'."""
  return create_verifier_agent()


def _clean_json_text(text: str) -> str:
  """Strips markdown code fences and extracts JSON object substring."""
  cleaned = text.strip()
  if cleaned.startswith("```"):
    lines = cleaned.splitlines()
    if lines and lines[0].startswith("```"):
      lines = lines[1:]
    if lines and lines[-1].strip().startswith("```"):
      lines = lines[:-1]
    cleaned = "\n".join(lines).strip()
  start_idx = cleaned.find("{")
  end_idx = cleaned.rfind("}")
  if start_idx != -1 and end_idx != -1 and start_idx < end_idx:
    cleaned = cleaned[start_idx : end_idx + 1]
  return cleaned


async def run_validation(report_text: str):
  """Programmatic execution of VRP verifier agent."""
  start_time = time.time()
  if not FLAGS.json_output:
    print(PRIVACY_NOTICE, flush=True)
    print("[Agent] Starting VRP verification and communicating with Gemini...", flush=True)
  else:
    print(PRIVACY_NOTICE, file=sys.stderr, flush=True)
  agent = create_verifier_agent()
  runner = _RUNNER_CLS(agent=agent)
  runner.auto_create_session = True
  
  user_message = types.Content(
      role="user",
      parts=[types.Part.from_text(text=f"Validate this report:\n\n{report_text}")]
  )

  verdict = None
  model_text_chunks = []
  debug_events = []
  async for event in runner.run_async(
      user_id="local_dev",
      session_id="triage_session",
      new_message=user_message,
  ):
    elapsed = time.time() - start_time
    func_calls = [fc.name for fc in (event.get_function_calls() or []) if fc.name]
    func_resps = [fr.name for fr in (event.get_function_responses() or []) if fr.name]
    if not FLAGS.json_output:
      if func_calls:
        print(
            f"[{event.author} @ {elapsed:.1f}s] Calling tool(s):"
            f" {', '.join(func_calls)}...",
            flush=True,
        )
      if func_resps:
        print(
            f"[{event.author} @ {elapsed:.1f}s] Tool response for:"
            f" {', '.join(func_resps)}",
            flush=True,
        )
    parts_info = []
    if event.content and event.content.parts:
      for p in event.content.parts:
        if p.text:
          parts_info.append(f"text({len(p.text)})")
        elif p.function_call:
          parts_info.append(f"fc({p.function_call.name})")
        elif p.function_response:
          parts_info.append(f"fr({p.function_response.name})")
        else:
          parts_info.append(
              f"other({p.model_dump() if hasattr(p, 'model_dump') else p})"
          )
    err_code = getattr(event, "error_code", None)
    err_msg = getattr(event, "error_message", None)
    debug_events.append(
        f"Event(author={event.author!r},"
        f" role={event.content.role if event.content else None!r},"
        f" parts={parts_info}, fc={func_calls}, fr={func_resps},"
        f" output_type={type(event.output).__name__ if event.output else None},"
        f" error={err_code!r}, err_msg={err_msg!r})"
    )
    if event.output:
      verdict = (
          event.output.model_dump()
          if hasattr(event.output, "model_dump")
          else event.output
      )
    elif event.content and event.content.parts:
      for part in event.content.parts:
        if part.text:
          if (
              event.author == "user"
              or event.content.role == "user"
              or event.author == "vrp_lookup_agent"
              or "Validate this report:" in part.text
          ):
            continue
          if not getattr(part, "thought", False):
            model_text_chunks.append(part.text)
          text_clean = _clean_json_text(part.text)
          try:
            verdict = json.loads(text_clean)
          except Exception:
            try:
              verdict = (
                  VrpVerdict.model_validate_json(text_clean).model_dump()
              )
            except Exception:
              pass

  if not verdict and model_text_chunks:
    combined_clean = _clean_json_text("".join(model_text_chunks))
    try:
      verdict = json.loads(combined_clean)
    except Exception:
      try:
        verdict = VrpVerdict.model_validate_json(combined_clean).model_dump()
      except Exception:
        pass

  if not verdict:
    try:
      session = await runner.session_service.get_session(
          app_name=runner.app_name,
          user_id="local_dev",
          session_id="triage_session",
      )
      if session and isinstance(session.state, dict) and "verdict" in session.state:
        val = session.state["verdict"]
        verdict = (
            val.model_dump() if hasattr(val, "model_dump") else val
        )
    except Exception:
      pass

  total_time = time.time() - start_time
  if verdict:
    if FLAGS.json_output:
      print(json.dumps(verdict, indent=2), flush=True)
    else:
      status = "✅ IN-SCOPE" if verdict.get("in_scope") else "❌ OUT-OF-SCOPE"
      print(f"\n--- VRP VERDICT: {status} ---", flush=True)
      print(f"[Execution Time: {total_time:.2f}s]", flush=True)
      print(f"Category: {verdict.get('verdict_category')}", flush=True)
      print(f"Explanation: {verdict.get('explanation')}", flush=True)
  else:
    print(f"Error: Agent failed to produce a structured verdict (after {total_time:.2f}s).", flush=True)
    print(f"[Debug] Total model text chunks collected: {len(model_text_chunks)}", flush=True)
    print(f"[Debug] Total events received in workflow: {len(debug_events)}", flush=True)
    for j, de in enumerate(debug_events, 1):
      print(f"  [{j}] {de}", flush=True)
    if model_text_chunks:
      print(
          "[Debug] Raw model output received:\n" + "".join(model_text_chunks),
          flush=True,
      )
    else:
      print(
          "[Debug] No response text was captured from the model. Please check"
          " RPC/API credentials or workflow event routing.",
          flush=True,
      )


async def main(argv):
  try:
    if hasattr(sys.stdout, "reconfigure"):
      sys.stdout.reconfigure(line_buffering=True)
    if hasattr(sys.stderr, "reconfigure"):
      sys.stderr.reconfigure(line_buffering=True)
  except Exception:
    pass

  if FLAGS.report_path:
    report_path = FLAGS.report_path
    if not os.path.exists(report_path):
      if report_path.startswith("google3/"):
        stripped = report_path.removeprefix("google3/")
        if os.path.exists(stripped):
          report_path = stripped
      elif "BUILD_WORKING_DIRECTORY" in os.environ:
        bwd_path = os.path.join(os.environ["BUILD_WORKING_DIRECTORY"], report_path)
        if os.path.exists(bwd_path):
          report_path = bwd_path

    with open(report_path, "r", encoding="utf-8") as f:
      await run_validation(f.read())
  else:
    print('REPL mode is internal-only. Please use --report_path')

if __name__ == '__main__':
  app.run(lambda argv: asyncio.run(main(argv)))