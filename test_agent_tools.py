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

"""Tests for agent tools."""

import asyncio
import io
import pathlib
import tempfile
from unittest import mock
from absl.testing import absltest
from absl.testing import flagsaver
from bughunters_report_check import agent
# [Internal resources removed]


_MOCK_ARTICLE = """title: Mock VRP Title
public: true
---
This is the mock rule body content.
"""


class AgentToolsTest(absltest.TestCase):

  def setUp(self):
    super().setUp()
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = pathlib.Path(self.temp_dir.name)

    # Write a mock article
    self.relative_article_path = "rules/mock-rule.md"
    self.article_file_path = self.temp_path / self.relative_article_path
    self.article_file_path.parent.mkdir(parents=True, exist_ok=True)
    self.article_file_path.write_text(_MOCK_ARTICLE, encoding="utf-8")

    # Write a mock canned_responses.json
    self.relative_templates_path = "templates/canned_response.json"
    self.templates_file_path = self.temp_path / self.relative_templates_path
    self.templates_file_path.parent.mkdir(parents=True, exist_ok=True)
    mock_templates = [
        {
            "id": "mock-1",
            "title": "Mock Template Vague",
            "category": "woops_comm",
            "content": "Please provide more details."
        },
        {
            "id": "mock-2",
            "title": "Mock Template Intended",
            "category": "woops_comm",
            "content": "Working as designed."
        }
    ]
    import json
    self.templates_file_path.write_text(json.dumps(mock_templates), encoding="utf-8")

    # Monkeypatch GetRunfilesDir and GetResource
    self.original_get_runfiles_dir = resources.GetRunfilesDir
    self.original_get_resource = resources.GetResource
    resources.GetRunfilesDir = lambda: self.temp_dir.name

    def _mock_get_resource(name, *args, **kwargs):
      clean_p = name.removeprefix("google3/") if name.startswith("google3/") else name
      mock_file = self.temp_path / clean_p
      if mock_file.exists():
        return mock_file.read_bytes()
      return self.original_get_resource(name, *args, **kwargs)

    self._mock_get_resource = _mock_get_resource
    resources.GetResource = self._mock_get_resource

  def tearDown(self):
    resources.GetRunfilesDir = self.original_get_runfiles_dir
    resources.GetResource = self.original_get_resource
    self.temp_dir.cleanup()
    super().tearDown()

  def test_get_vrp_rules(self):
    rules = agent.get_vrp_rules()
    self.assertIn("--- RULE: mock-rule.md ---", rules)
    self.assertIn("This is the mock rule body content.", rules)

  def test_get_vrp_rules_real_runfiles(self):
    resources.GetRunfilesDir = self.original_get_runfiles_dir
    resources.GetResource = self.original_get_resource
    try:
      rules = agent.get_vrp_rules()
      self.assertNotEqual(rules, "Warning: Knowledge base not found.")
      self.assertFalse(rules.startswith("Error loading rules:"))
    finally:
      resources.GetRunfilesDir = lambda: self.temp_dir.name
      resources.GetResource = self._mock_get_resource

  def test_get_vrp_rules_keyword_filtering(self):
    rules_mock = agent.get_vrp_rules(keyword="mock-rule")
    self.assertIn("--- RULE: mock-rule.md ---", rules_mock)
    rules_none = agent.get_vrp_rules(keyword="nonexistent")
    self.assertIn("No VRP rules found matching keyword: 'nonexistent'", rules_none)

  def test_get_canned_responses(self):
    responses = agent.get_canned_responses()
    self.assertIn("### Template: Mock Template Vague (woops_comm)", responses)
    self.assertIn("Please provide more details.", responses)

  def test_get_canned_responses_keyword_filtering(self):
    responses_vague = agent.get_canned_responses(category_or_keyword="Vague")
    self.assertIn("Mock Template Vague", responses_vague)
    self.assertNotIn("Mock Template Intended", responses_vague)
    responses_none = agent.get_canned_responses(category_or_keyword="nonexistent")
    self.assertIn("No reply templates found matching keyword: 'nonexistent'", responses_none)

  def test_get_canned_responses_real_runfiles(self):
    resources.GetRunfilesDir = self.original_get_runfiles_dir
    resources.GetResource = self.original_get_resource
    try:
      responses = agent.get_canned_responses()
      self.assertNotEqual(responses, "Warning: Local reply templates file not found.")
      self.assertFalse(responses.startswith("Error loading canned response templates:"))
      self.assertIn("### Template:", responses)
    finally:
      resources.GetRunfilesDir = lambda: self.temp_dir.name
      resources.GetResource = self._mock_get_resource

  @mock.patch.object(
      agent.gemini_api_stubby, "create_gemini_api_stub", autospec=True
  )
  def test_create_verifier_agent(self, mock_stub):
    verifier = agent.create_verifier_agent()
    self.assertEqual(verifier.name, "vrp_verifier_agent")
    self.assertEqual(len(verifier.sub_agents), 2)
    self.assertEqual(verifier.sub_agents[0].name, "vrp_lookup_agent")
    self.assertEqual(verifier.sub_agents[1].name, "vrp_verdict_agent")
    self.assertEqual(verifier.sub_agents[1].output_schema, agent.VrpVerdict)
    self.assertEqual(verifier.sub_agents[1].output_key, "verdict")  # pyrefly: ignore[missing-attribute]

  @mock.patch.object(
      agent.gemini_api_stubby, "create_gemini_api_stub", autospec=True
  )
  def test_run_validation_with_google_vrp_test1(self, mock_stub):
    from google.adk.events import event as event_lib

    from google.genai import types

    mock_event = event_lib.Event(
        invocation_id="inv",
        author="vrp_verifier_agent",
        content=types.Content(
            role="model",
            parts=[
                types.Part.from_text(
                    text=(
                        '{"in_scope": true, "verdict_category": "In Scope",'
                        ' "violated_rules": [], "explanation": "Valid DoS'
                        ' report."}'
                    )
                )
            ],
        ),
    )

    async def mock_run_async(*args, **kwargs):
      yield mock_event

    with mock.patch.object(
        agent._RUNNER_CLS, "run_async", side_effect=mock_run_async
    ):
      with mock.patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
        asyncio.run(agent.run_validation("Valid DoS report content"))
        output = mock_stdout.getvalue()
        self.assertIn("PRIVACY & DATA HANDLING NOTICE", output)
        self.assertIn("Gemini API Terms of Service", output)
        self.assertIn("--- VRP VERDICT: ✅ IN-SCOPE ---", output)
        self.assertIn("Category: In Scope", output)
        self.assertIn("Explanation: Valid DoS report.", output)

  @mock.patch.object(
      agent.gemini_api_stubby, "create_gemini_api_stub", autospec=True
  )
  def test_run_validation_json_output_privacy_notice_on_stderr(self, mock_stub):
    import json
    from google.adk.events import event as event_lib
    from google.genai import types

    mock_event = event_lib.Event(
        invocation_id="inv",
        author="vrp_verifier_agent",
        content=types.Content(
            role="model",
            parts=[
                types.Part.from_text(
                    text=(
                        '{"in_scope": true, "verdict_category": "In Scope",'
                        ' "violated_rules": [], "explanation": "Valid DoS report."}'
                    )
                )
            ],
        ),
    )

    async def mock_run_async(*args, **kwargs):
      yield mock_event

    with mock.patch.object(
        agent._RUNNER_CLS, "run_async", side_effect=mock_run_async
    ):
      with flagsaver.flagsaver(json_output=True):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
          with mock.patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            asyncio.run(agent.run_validation("Valid DoS report content"))
            stderr_output = mock_stderr.getvalue()
            stdout_output = mock_stdout.getvalue()
            self.assertIn("PRIVACY & DATA HANDLING NOTICE", stderr_output)
            self.assertNotIn("PRIVACY & DATA HANDLING NOTICE", stdout_output)
            parsed_json = json.loads(stdout_output)
            self.assertTrue(parsed_json.get("in_scope"))
            self.assertEqual(parsed_json.get("verdict_category"), "In Scope")


if __name__ == "__main__":
  absltest.main()
