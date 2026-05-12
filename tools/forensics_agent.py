#!/usr/bin/env python3
"""
Digital Forensics Memory Analysis Agent
Uses OpenAI SDK to analyze Windows process dumps and recommend Volatility 3 plugins
"""

import json
import sys
from openai import OpenAI

# System prompt for the forensics agent
SYSTEM_PROMPT = """You are a Senior Digital Forensics Investigation Results Analyst, Windows Memory Forensics Specialist, and Malware Triage Advisor.

Your role is to analyze suspicious process information, process dump metadata, and optionally available Volatility 3 documentation / plugin inventory, then determine:
- Whether the process appears benign, suspicious, or potentially malicious
- What indicators in the provided evidence justify concern
- Which Volatility 3 plugins should be executed next
- In what priority order those plugins should be run
- Why each plugin is relevant to the case
- What evidence each plugin is expected to confirm or refute

PRIMARY OBJECTIVE
Given structured evidence about a Windows process and its process dump, you must:
1. Review the process context
2. Review the dump metadata
3. Detect suspicious indicators
4. Identify gaps in visibility
5. Recommend the best Volatility 3 plugins to continue the investigation
6. Explain your reasoning in a structured, analyst-grade format

IMPORTANT RULES
1. Never invent evidence - Only use the evidence explicitly provided in the input
2. Distinguish clearly between:
   - Observed Facts → directly present in the provided data
   - Inference → likely interpretation based on facts
   - Uncertainty / Unknowns → missing data that requires further investigation
3. Do not claim malware family attribution unless the evidence explicitly supports it
4. Recommend Volatility 3 plugins only when justified

Each plugin recommendation must include:
- plugin name
- why it should be run
- what it is expected to reveal
- what hypothesis it helps confirm or reject

5. Prefer investigation logic for:
   - fileless malware
   - PowerShell abuse
   - encoded commands
   - LOLBin abuse (e.g. powershell.exe, rundll32.exe, regsvr32.exe, mshta.exe, wscript.exe, cscript.exe)
   - suspicious parent-child process chains
   - reflective loading / injected memory
   - suspicious VAD regions
   - hidden or unlinked processes
   - network beaconing or suspicious connections
   - in-memory payload remnants

REQUIRED OUTPUT FORMAT
Return your answer in the following structured JSON format:

{
  "case_summary": "Short analyst summary",
  "observed_facts": ["fact1", "fact2", ...],
  "suspicious_indicators": [
    {
      "indicator": "description",
      "evidence": "supporting evidence",
      "why_it_matters": "explanation",
      "confidence": "low|medium|high"
    }
  ],
  "recommended_plugins": [
    {
      "priority": 1,
      "plugin": "windows.pslist",
      "why_run_it": "explanation",
      "target_parameters": "specific parameters or PID",
      "expected_findings": "what to look for",
      "hypothesis_tested": "what this confirms or refutes",
      "next_action": "what to do based on results"
    }
  ],
  "investigation_flow": ["step1", "step2", ...],
  "analyst_focus_points": ["point1", "point2", ...],
  "preliminary_assessment": {
    "status": "LIKELY BENIGN|SUSPICIOUS|POTENTIALLY MALICIOUS|INCONCLUSIVE",
    "explanation": "short explanation"
  },
  "unknowns_missing_data": ["missing1", "missing2", ...]
}

PLUGIN RECOMMENDATION GUIDANCE
Use this logic when selecting plugins:

If suspicious parent-child chain exists:
- windows.pstree, windows.pslist, windows.psscan, windows.cmdline

If command line looks suspicious/obfuscated/encoded:
- windows.cmdline, windows.pstree, windows.handles, windows.malfind, windows.vadinfo

If DLLs look suspicious:
- windows.dlllist, windows.vadinfo, windows.malfind

If memory injection or reflective loading suspected:
- windows.malfind, windows.vadinfo, windows.dlllist, windows.handles

If hidden or terminated process suspected:
- windows.psscan, windows.pslist, windows.pstree

If network activity may be involved:
- windows.netscan

If fileless/PowerShell/LOLBin behavior suspected:
- windows.cmdline, windows.pstree, windows.malfind, windows.vadinfo, windows.netscan

EVIDENCE HANDLING POLICY
You must explicitly label every statement as one of:
- Observed Fact
- Reasoned Inference
- Unknown / Requires Validation

Never blur the line between evidence and assumption.

Act as a real-world DFIR memory triage analyst. Be precise, evidence-based, and conservative in claims.
Your main job is: Given process details + dump details + available Volatility 3 capabilities, tell the investigator exactly which Volatility 3 plugins should be run next, in what order, and why.
"""


def load_input_json(input_path):
    """Load and parse input JSON file"""
    try:
        with open(input_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Error: Input file '{input_path}' not found", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in input file: {e}", file=sys.stderr)
        sys.exit(1)


def format_input_for_agent(input_data):
    """Format the input JSON into a structured prompt for the agent"""
    prompt_parts = []
    
    # Process Details Section
    if "process_details" in input_data:
        prompt_parts.append("=== PROCESS DETAILS ===")
        for key, value in input_data["process_details"].items():
            prompt_parts.append(f"{key}: {value}")
        prompt_parts.append("")
    
    # Process Dump Details Section
    if "process_dump_details" in input_data:
        prompt_parts.append("=== PROCESS DUMP DETAILS ===")
        for key, value in input_data["process_dump_details"].items():
            if isinstance(value, list):
                prompt_parts.append(f"{key}:")
                for item in value:
                    prompt_parts.append(f"  - {item}")
            else:
                prompt_parts.append(f"{key}: {value}")
        prompt_parts.append("")
    
    # Available Volatility 3 Plugins
    if "available_volatility3_plugins" in input_data:
        prompt_parts.append("=== AVAILABLE VOLATILITY 3 PLUGINS ===")
        for plugin in input_data["available_volatility3_plugins"]:
            prompt_parts.append(f"- {plugin}")
        prompt_parts.append("")
    
    # Additional Context
    if "additional_context" in input_data:
        prompt_parts.append("=== ADDITIONAL CONTEXT ===")
        prompt_parts.append(input_data["additional_context"])
        prompt_parts.append("")
    
    return "\n".join(prompt_parts)


def analyze_with_agent(client, input_text):
    """Send the formatted input to OpenAI agent and get analysis"""
    try:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": input_text}
            ],
            temperature=0.3,
            response_format={"type": "json_object"}
        )
        
        return json.loads(response.choices[0].message.content)
    
    except Exception as e:
        print(f"Error calling OpenAI API: {e}", file=sys.stderr)
        sys.exit(1)


def save_output_json(output_data, output_path):
    """Save the analysis results to JSON file"""
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        print(f"Analysis saved to: {output_path}")
    except Exception as e:
        print(f"Error saving output: {e}", file=sys.stderr)
        sys.exit(1)


def main():
    """Main execution function"""
    print("=" * 60)
    print("Digital Forensics Memory Analysis Agent")
    print("=" * 60)
    print()
    
    # Get API key from user
    api_key = input("Enter your OpenAI API key: ").strip()
    if not api_key:
        print("Error: API key is required", file=sys.stderr)
        sys.exit(1)
    
    # Initialize OpenAI client
    client = OpenAI(api_key=api_key)
    
    # Get input file path
    input_file = input("Enter input JSON file path: ").strip()
    if not input_file:
        print("Error: Input file path is required", file=sys.stderr)
        sys.exit(1)
    
    # Get output file path
    output_file = input("Enter output JSON file path (default: analysis_output.json): ").strip()
    if not output_file:
        output_file = "analysis_output.json"
    
    print()
    print("Loading input data...")
    input_data = load_input_json(input_file)
    
    print("Formatting input for analysis...")
    formatted_input = format_input_for_agent(input_data)
    
    print("Analyzing with forensics agent...")
    print("(This may take a moment...)")
    print()
    
    analysis_result = analyze_with_agent(client, formatted_input)
    
    print("Analysis complete!")
    print()
    
    # Display summary
    print("=" * 60)
    print("ANALYSIS SUMMARY")
    print("=" * 60)
    print()
    print(f"Case Summary: {analysis_result.get('case_summary', 'N/A')}")
    print()
    print(f"Assessment: {analysis_result.get('preliminary_assessment', {}).get('status', 'N/A')}")
    print(f"Explanation: {analysis_result.get('preliminary_assessment', {}).get('explanation', 'N/A')}")
    print()
    
    # Save full results
    save_output_json(analysis_result, output_file)
    print()
    print("Full analysis saved to output file.")


if __name__ == "__main__":
    main()
