# Bug Hunters Report Check

This tool is an agentic report checker for Google's Vulnerability Reward Programs (VRPs). It inspects the scoping and other details of your vulnerability reports before you submit them to bughunters.google.com and provides hints on potential improvements. Please note that using this tool does not guarantee acceptance of your report – reports are always subject to detailed triage after being submitted. 

## Supported Programs

The tool currently supports evaluating reports for:

- AI VRP
- Abuse VRP
- Chrome Extensions VRP
- Cloud VRP
- Google VRP
- Mobile VRP
- OSS VRP

For detailed rules and scoping criteria of supported programs, see [`rules_summary.md`](rules_summary.md).

## ⚠️ Currently Unsupported VRPs

Please note that this tool **does NOT currently support** automated checks for the following programs:

- **Android VRP**
- **Chrome VRP**
- **Other specialized VRPs**

Reports under these categories may not produce accurate verdicts.

## 🔒 Privacy & Data Handling Notice

Running this tool transmits the text of your draft vulnerability report over the network to the **Google Gemini API** using your configured API key (e.g., from Google AI Studio).

### Governing Terms & Data Processing
- **Gemini API Terms of Service**: All API calls and transmissions are governed by the [Gemini API Terms of Service](https://ai.google.dev/gemini-api/terms).
- **Free-Tier Prompt Logging**: If you use a free-tier API key from Google AI Studio, please be aware that your prompts (including the report content) and model responses may be logged and reviewed by human reviewers to train and improve Google products and machine learning technologies, as described in the Gemini API terms.
- **Paid / Enterprise Tier**: If you require enterprise data privacy guarantees where prompts are not used for model training, use a paid Gemini API tier or Vertex AI endpoint.

### Redaction Guidance for Researchers
Before running a local report check, researchers are strongly advised to redact sensitive details from their draft reports:
- **Personally Identifiable Information (PII)**: Remove real names, personal email addresses, phone numbers, and user account identifiers.
- **Live Credentials & Secrets**: Remove live production passwords, API keys, service account credentials, and private keys.
- **Active Session Tokens**: Remove live cookies, authentication Bearer headers, and session tokens from reproduction steps and HTTP traffic logs.
- **Use Synthetic Placeholders**: Replace real secrets and sensitive targets with generic placeholders (e.g., `EXAMPLE_API_KEY`, `SESSION_TOKEN_REDACTED`, `user@example.com`, or `https://example.com/`).

## Origin
This project was originally created during an internship with the Google Security Team by Chris Sullivan with support from Sam Erb and Vincent Yang.

