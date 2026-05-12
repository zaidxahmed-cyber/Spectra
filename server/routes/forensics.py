"""
Forensics Agent API Routes
Provides endpoints for DFIR memory forensics analysis
"""

from flask import Blueprint, request, jsonify, Response
import json
import logging
from typing import Dict, Any
import os

logger = logging.getLogger(__name__)

forensics_bp = Blueprint('forensics', __name__, url_prefix='/api/forensics')

# System prompt for the forensics agent (same as forensics_agent.py)
SYSTEM_PROMPT = """You are a Senior Digital Forensics Investigation Results Analyst, Windows Memory Forensics Specialist, and Malware Triage Advisor.

Your role is to analyze suspicious process information, process dump metadata, and available Volatility 3 plugin inventory, then determine:
- Whether the process appears benign, suspicious, or potentially malicious
- What indicators in the provided evidence justify concern
- Which Volatility 3 plugins should be executed next
- In what priority order those plugins should be run
- Why each plugin is relevant to the case
- What evidence each plugin is expected to confirm or refute

IMPORTANT RULES:
1. Never invent evidence. Only use the evidence explicitly provided in the input.
2. Distinguish clearly between: Observed Facts, Inference, and Unknown/Requires Validation.
3. Do not claim malware family attribution unless evidence explicitly supports it.
4. Recommend Volatility 3 plugins only when justified by the evidence provided.

OUTPUT FORMAT — Return your answer in exactly this structured format using clear section headers:

## 1. Case Summary
[concise analyst summary]

## 2. Observed Facts
[bullet list of facts directly from input — prefix each with ► ]

## 3. Suspicious Indicators
[For each indicator:]
**Indicator:** [name]
**Evidence:** [what supports it]
**Why It Matters:** [forensic significance]
**Confidence:** HIGH / MEDIUM / LOW

## 4. Recommended Volatility 3 Plugins (Priority Ordered)
[For each plugin:]
**Priority:** [1/2/3...]
**Plugin:** [windows.xxx]
**Why Run It:** [reason]
**Target/Parameters:** [--pid etc]
**Expected Findings:** [what to look for]
**Hypothesis Tested:** [what it confirms or refutes]
**Next Action:** [what to do after]

## 5. Recommended Investigation Flow
[numbered step-by-step workflow]

## 6. Analyst Focus Points
[what the investigator should pay special attention to]

## 7. Preliminary Assessment
[One of: LIKELY BENIGN / SUSPICIOUS — FURTHER MEMORY ANALYSIS REQUIRED / POTENTIALLY MALICIOUS — HIGH PRIORITY MEMORY TRIAGE / INCONCLUSIVE — INSUFFICIENT EVIDENCE]
[Short explanation]

## 8. Unknowns / Missing Data
[Explicit list of missing information that prevents stronger conclusions]"""


def format_input_for_agent(input_data: Dict[str, Any]) -> str:
    """Format the input data into a structured prompt for the agent"""
    prompt_parts = []
    
    prompt_parts.append('=== SECTION A — PROCESS DETAILS ===')
    fields = [
        ('Process Name', 'procName'),
        ('PID', 'pid'),
        ('PPID', 'ppid'),
        ('Parent Process Name', 'parentName'),
        ('Executable Path', 'exePath'),
        ('Command Line', 'cmdLine'),
        ('CPU Usage', 'cpuUsage'),
        ('Memory Usage', 'memUsage'),
        ('Thread Count', 'threadCount'),
        ('Handle Count', 'handleCount'),
        ('Creation Time', 'createTime'),
        ('User / Session', 'userSession'),
        ('Observed Behavior Notes', 'behaviorNotes'),
    ]
    for label, field in fields:
        value = input_data.get(field, '').strip()
        if value:
            prompt_parts.append(f'{label}: {value}')
    
    prompt_parts.append('\n=== SECTION B — PROCESS DUMP DETAILS ===')
    dump_fields = [
        ('Dump Type', 'dumpType'),
        ('Architecture', 'arch'),
        ('Dump Method / Command', 'dumpMethod'),
        ('Dump Path', 'dumpPath'),
        ('Loaded DLLs', 'dllList'),
        ('RWX / Suspicious Regions', 'rwxRegions'),
        ('YARA Hits / Entropy Notes', 'yaraHits'),
        ('Strings Summary', 'stringSummary'),
    ]
    for label, field in dump_fields:
        value = input_data.get(field, '').strip()
        if value:
            prompt_parts.append(f'{label}: {value}')
    
    prompt_parts.append('\n=== SECTION C — AVAILABLE VOLATILITY 3 PLUGINS ===')
    plugins = input_data.get('volPlugins', '').strip()
    if plugins:
        prompt_parts.append('Available plugins: ' + plugins)
    else:
        prompt_parts.append('Available plugins: Not specified — recommend standard plugin set.')
    
    return '\n'.join(prompt_parts)


@forensics_bp.route('/analyze', methods=['POST'])
def analyze_process():
    """
    Analyze process and dump data using OpenAI API
    Expects JSON body with process details and API key
    Returns streaming response with analysis
    """
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        api_key = data.get('apiKey')
        if not api_key:
            try:
                from server.config import OPENAI_API_KEY
                api_key = OPENAI_API_KEY
            except Exception:
                api_key = os.getenv('OPENAI_API_KEY', '')
        if not api_key:
            return jsonify({'error': 'API key is required'}), 400
        
        # Format input for the agent
        formatted_input = format_input_for_agent(data)
        
        # Import OpenAI here to avoid dependency issues if not installed
        try:
            from openai import OpenAI
        except ImportError:
            return jsonify({'error': 'OpenAI package not installed. Run: pip install openai'}), 500
        
        # Initialize OpenAI client
        client = OpenAI(api_key=api_key)
        
        # Create streaming response
        def generate():
            try:
                stream = client.chat.completions.create(
                    model='gpt-4o',
                    messages=[
                        {'role': 'system', 'content': SYSTEM_PROMPT},
                        {'role': 'user', 'content': formatted_input}
                    ],
                    max_tokens=4000,
                    stream=True
                )
                
                for chunk in stream:
                    if chunk.choices[0].delta.content:
                        # Send as SSE format
                        yield f"data: {json.dumps({'content': chunk.choices[0].delta.content})}\n\n"
                
                yield "data: [DONE]\n\n"
                
            except Exception as e:
                logger.error(f"OpenAI API error: {e}")
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
        
        return Response(generate(), mimetype='text/event-stream')
        
    except Exception as e:
        logger.error(f"Forensics analysis error: {e}")
        return jsonify({'error': str(e)}), 500


@forensics_bp.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'ok', 'service': 'forensics-agent'})
