#!/usr/bin/env python3
"""
Sigma to Falco/LogQL/LogsQL Converter for SIB

Converts Sigma rules to:
1. Falco rules (for syscall-level detection)
2. LogQL alerts (for log-based detection in Loki - Grafana stack)
3. LogsQL alerts (for log-based detection in VictoriaLogs - VM stack)

Usage:
    ./sigma2sib.py rules/          # Convert all rules in directory
    ./sigma2sib.py rule.yml        # Convert single rule
    ./sigma2sib.py rule.yml -o falco   # Output Falco format
    ./sigma2sib.py rule.yml -o logql   # Output LogQL format (Loki)
    ./sigma2sib.py rule.yml -o logsql  # Output LogsQL format (VictoriaLogs)
"""

import argparse
import sys
import yaml
import re
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any

# MITRE ATT&CK mapping for tags
MITRE_TACTICS = {
    'initial_access': 'TA0001',
    'execution': 'TA0002',
    'persistence': 'TA0003',
    'privilege_escalation': 'TA0004',
    'defense_evasion': 'TA0005',
    'credential_access': 'TA0006',
    'discovery': 'TA0007',
    'lateral_movement': 'TA0008',
    'collection': 'TA0009',
    'exfiltration': 'TA0010',
    'command_and_control': 'TA0011',
    'impact': 'TA0012',
}

# Sigma to Falco field mapping
SIGMA_TO_FALCO_FIELDS = {
    'CommandLine': 'proc.cmdline',
    'Image': 'proc.exe',
    'ParentImage': 'proc.pname',
    'User': 'user.name',
    'TargetFilename': 'fd.name',
    # Sysmon network events describe the connection's initiator: source is the
    # client, destination the server (Falco has no fd.dip/fd.dport).
    'SourceIp': 'fd.cip',
    'DestinationIp': 'fd.sip',
    'DestinationPort': 'fd.sport',
    'ProcessName': 'proc.name',
    'CurrentDirectory': 'proc.cwd',
}

# Sigma to LogsQL field mapping (VictoriaLogs)
SIGMA_TO_LOGSQL_FIELDS = {
    'CommandLine': 'proc.cmdline',
    'Image': 'proc.exe',
    'User': 'user.name',
    'ProcessName': 'proc.name',
    'TargetFilename': 'fd.name',
    'SourceIp': 'fd.cip',
    'DestinationIp': 'fd.sip',
}


def load_sigma_rule(path: Path) -> Dict[str, Any]:
    """Load a Sigma rule from YAML file."""
    with open(path, 'r') as f:
        rule = yaml.safe_load(f)
    if not isinstance(rule, dict):
        raise ValueError('Expected a Sigma rule mapping')
    return rule


def sigma_priority_to_falco(level: str) -> str:
    """Convert Sigma level to Falco priority."""
    mapping = {
        'critical': 'CRITICAL',
        'high': 'ERROR',
        'medium': 'WARNING',
        'low': 'NOTICE',
        'informational': 'INFORMATIONAL',
    }
    return mapping.get(level.lower(), 'WARNING')


def extract_mitre_tags(tags: List[str]) -> List[str]:
    """Extract MITRE ATT&CK tags from Sigma tags."""
    mitre_tags = []
    for tag in tags or []:
        tag_lower = tag.lower()
        if tag_lower.startswith('attack.'):
            technique = tag_lower.replace('attack.', '')
            # Check if it's a tactic
            if technique in MITRE_TACTICS:
                mitre_tags.append(f'mitre_{technique}')
            # Check if it's a technique ID
            elif technique.startswith('t'):
                mitre_tags.append(f'mitre_technique_{technique.upper()}')
            else:
                mitre_tags.append(f'mitre_{technique.replace("_", "")}')
    return mitre_tags


# Sigma field modifier → Falco operator
SIGMA_MODIFIER_TO_FALCO_OP = {
    'contains': 'contains',
    'endswith': 'endswith',
    'startswith': 'startswith',
    'equals': '=',
}

FALCO_EVENT_GUARDS = {
    'process_creation': 'spawned_process',
    # Unix socket paths are accessed through connect, not a regular file open.
    'file_access': '(open_read or (evt.type = connect and fd.typechar = u))',
    'file_change': 'open_write',
    'network_connection': 'outbound',
}


def _join(operator, clauses):
    if not clauses:
        raise ValueError('Empty selection or value list')
    if len(clauses) == 1:
        return clauses[0]
    return '(' + f' {operator} '.join(clauses) + ')'


def _falco_clause(field, operator, value):
    if type(value) not in (str, int) or not str(value):
        raise ValueError(f'Unsupported value for {field}: {value!r}')
    value = str(value)
    if '?' in value or not value.isprintable():
        raise ValueError(f'Unsupported pattern: {value!r}')
    if '*' in value:
        clean = value.strip('*')
        if operator != '=' or not clean or '*' in clean:
            raise ValueError(f'Unsupported wildcard pattern: {value!r}')
        if value.startswith('*'):
            operator = 'contains' if value.endswith('*') else 'endswith'
        else:
            operator = 'startswith'
        value = clean
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    return f'{field} {operator} "{escaped}"'


def _falco_field(field, pattern):
    if not isinstance(field, str):
        raise ValueError(f'Invalid field: {field!r}')
    name, *modifiers = field.split('|')
    match_all = modifiers[-1:] == ['all']
    if match_all:
        modifiers.pop()
    modifier = modifiers[0] if modifiers else 'equals'
    if (name not in SIGMA_TO_FALCO_FIELDS or len(modifiers) > 1
            or modifier not in SIGMA_MODIFIER_TO_FALCO_OP):
        raise ValueError(f'Unsupported Sigma field or modifier: {field}')
    values = pattern if isinstance(pattern, list) else [pattern]
    clauses = [_falco_clause(SIGMA_TO_FALCO_FIELDS[name], SIGMA_MODIFIER_TO_FALCO_OP[modifier], v)
               for v in values]
    return _join('and' if match_all else 'or', clauses)


def _falco_selection(selection):
    alternatives = selection if isinstance(selection, list) else [selection]
    clauses = []
    for item in alternatives:
        if not isinstance(item, dict):
            raise ValueError('Expected a selection mapping or list of mappings')
        clauses.append(_join('and', [_falco_field(k, v) for k, v in item.items()]))
    return _join('or', clauses)


def convert_detection_to_falco_condition(detection: Dict[str, Any]) -> str:
    """Parse Sigma conditions with precedence not > and > or."""
    if not isinstance(detection, dict) or not isinstance(detection.get('condition'), str):
        raise ValueError('Expected a Sigma condition string')
    selections = {k: v for k, v in detection.items() if k != 'condition'}
    if any(not isinstance(k, str) for k in selections):
        raise ValueError('Invalid selection name')
    tokens = re.findall(r'[()]|[^()\s]+', detection['condition'])
    tokens.reverse()

    def take():
        if not tokens:
            raise ValueError('Unexpected end of Sigma condition')
        return tokens.pop()

    def accept(word):
        if tokens and tokens[-1].lower() == word:
            tokens.pop()
            return True
        return False

    def factor():
        if accept('not'):
            return f'not ({factor()})'
        if accept('('):
            result = expression()
            if not accept(')'):
                raise ValueError('Missing closing parenthesis')
            return result
        name = take()
        if name.lower() in ('1', 'any', 'all') and accept('of'):
            target = take()
            if target.lower() == 'them':
                matches = list(selections)
            elif re.fullmatch(r'[\w-]*\*', target):
                matches = [k for k in selections if k.startswith(target[:-1])]
            else:
                raise ValueError(f'Unsupported selection pattern: {target}')
            if not matches:
                raise ValueError(f'No selections match {target}')
            op = 'and' if name.lower() == 'all' else 'or'
            return _join(op, [_falco_selection(selections[k]) for k in matches])
        if name.lower() in ('and', 'or', ')') or name not in selections:
            raise ValueError(f'Expected a known selection, got {name!r}')
        return _falco_selection(selections[name])

    def conjunction():
        parts = [factor()]
        while accept('and'):
            parts.append(factor())
        return _join('and', parts)

    def expression():
        parts = [conjunction()]
        while accept('or'):
            parts.append(conjunction())
        return _join('or', parts)

    result = expression()
    if tokens:
        raise ValueError(f'Unexpected token in condition: {tokens[-1]!r}')
    return result


def convert_detection_to_logql(detection: Dict[str, Any], logsource: Dict[str, Any]) -> str:
    """Convert Sigma detection block to LogQL query."""
    patterns = []
    
    for key, value in detection.items():
        if key == 'condition':
            continue
            
        if isinstance(value, dict):
            for field, pattern in value.items():
                if isinstance(pattern, list):
                    patterns.extend(pattern)
                elif isinstance(pattern, str):
                    # Remove wildcards for LogQL
                    clean = pattern.replace('*', '')
                    if clean:
                        patterns.append(clean)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field, pattern in item.items():
                        clean = str(pattern).replace('*', '')
                        if clean:
                            patterns.append(clean)
    
    # Determine log source selector
    category = logsource.get('category', 'process_creation')
    product = logsource.get('product', 'linux')
    
    if product == 'linux' and category == 'process_creation':
        selector = '{source="syscall"}'
    elif product == 'windows':
        selector = '{job="windows"}'
    else:
        selector = '{job=~".+"}'
    
    # Build line filters
    if len(patterns) == 1:
        line_filter = f'|= "{re.escape(patterns[0])}"'
    elif len(patterns) > 1:
        regex_pattern = '|'.join(re.escape(p) for p in patterns)
        line_filter = f'|~ "(?i)({regex_pattern})"'
    else:
        line_filter = ''
    
    return f'{selector} {line_filter}'


def sigma_to_falco(sigma: Dict[str, Any], source_file: str = '') -> str:
    """Convert a Sigma rule to Falco rule format."""
    title = sigma.get('title', 'Unknown Rule')
    description = sigma.get('description', title)
    level = sigma.get('level', 'medium')
    tags = sigma.get('tags', [])
    detection = sigma.get('detection', {})
    logsource = sigma.get('logsource', {})
    
    # Convert to Falco format
    if not isinstance(logsource, dict) or logsource.get('product', 'linux') != 'linux':
        raise ValueError(f'Unsupported Falco log source: {logsource}')
    guard = FALCO_EVENT_GUARDS.get(logsource.get('category'))
    if not guard:
        raise ValueError(f'Unsupported Falco log source: {logsource}')
    priority = sigma_priority_to_falco(level)
    mitre_tags = extract_mitre_tags(tags)
    condition = convert_detection_to_falco_condition(detection)
    
    # Build Falco rule
    falco_rule = f'''# Converted from Sigma rule: {source_file}
# Original: {title}
- rule: {title}
  desc: "{description}"
  condition: >
    {guard} and
    {condition}
  output: >
    Sigma Alert: {title}
    (user=%user.name cmd=%proc.cmdline file=%fd.name)
  priority: {priority}
  tags: [{", ".join(mitre_tags + ["sigma"])}]
'''
    return falco_rule


def sigma_to_logql_alert(sigma: Dict[str, Any], source_file: str = '') -> Dict[str, Any]:
    """Convert a Sigma rule to Loki alerting rule format."""
    title = sigma.get('title', 'Unknown Rule')
    description = sigma.get('description', title)
    level = sigma.get('level', 'medium')
    tags = sigma.get('tags', [])
    detection = sigma.get('detection', {})
    logsource = sigma.get('logsource', {})
    
    mitre_tags = extract_mitre_tags(tags)
    logql_query = convert_detection_to_logql(detection, logsource)
    
    # Build Loki alerting rule
    alert_rule = {
        'name': f'sigma_{title.replace(" ", "_").lower()}',
        'rules': [{
            'alert': title.replace(' ', '_'),
            'expr': f'count_over_time({logql_query} [5m]) > 0',
            'for': '0m',
            'labels': {
                'severity': level,
                'source': 'sigma',
            },
            'annotations': {
                'summary': title,
                'description': description,
                'mitre': ', '.join(mitre_tags),
            }
        }]
    }
    return alert_rule


def convert_detection_to_logsql(detection: Dict[str, Any], logsource: Dict[str, Any]) -> str:
    """Convert Sigma detection block to LogsQL query (VictoriaLogs)."""
    conditions = []
    
    for key, value in detection.items():
        if key == 'condition':
            continue
            
        if isinstance(value, dict):
            for field, pattern in value.items():
                logsql_field = SIGMA_TO_LOGSQL_FIELDS.get(field, field.lower())
                
                if isinstance(pattern, list):
                    # Multiple values - OR them with parentheses
                    sub_conditions = []
                    for p in pattern:
                        clean = str(p).replace('*', '')
                        if clean:
                            sub_conditions.append(f'"{clean}"')
                    if sub_conditions:
                        conditions.append(f'({" OR ".join(sub_conditions)})')
                elif isinstance(pattern, str):
                    # Remove wildcards, LogsQL does substring matching by default
                    clean = pattern.replace('*', '')
                    if clean:
                        conditions.append(f'"{clean}"')
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field, pattern in item.items():
                        clean = str(pattern).replace('*', '')
                        if clean:
                            conditions.append(f'"{clean}"')
    
    # Determine log source filter
    category = logsource.get('category', 'process_creation')
    product = logsource.get('product', 'linux')
    
    if product == 'linux' and category == 'process_creation':
        source_filter = 'source:syscall'
    elif product == 'windows':
        source_filter = 'source:windows'
    else:
        source_filter = '*'
    
    # Build LogsQL query
    if conditions:
        return f'{source_filter} AND ({" AND ".join(conditions)})'
    else:
        return source_filter


def sigma_to_logsql_alert(sigma: Dict[str, Any], source_file: str = '') -> Dict[str, Any]:
    """Convert a Sigma rule to VictoriaLogs alerting rule format."""
    title = sigma.get('title', 'Unknown Rule')
    description = sigma.get('description', title)
    level = sigma.get('level', 'medium')
    tags = sigma.get('tags', [])
    detection = sigma.get('detection', {})
    logsource = sigma.get('logsource', {})
    
    mitre_tags = extract_mitre_tags(tags)
    logsql_query = convert_detection_to_logsql(detection, logsource)
    
    # Build VictoriaLogs alerting rule (vmalert format)
    alert_rule = {
        'name': f'sigma_{title.replace(" ", "_").lower()}',
        'rules': [{
            'alert': title.replace(' ', '_'),
            'expr': f'{logsql_query} | stats count() as hits',
            'for': '0m',
            'labels': {
                'severity': level,
                'source': 'sigma',
            },
            'annotations': {
                'summary': title,
                'description': description,
                'mitre': ', '.join(mitre_tags),
                'query': logsql_query,
            }
        }]
    }
    return alert_rule


def convert_file(input_path: Path, output_format: str = 'both') -> None:
    """Convert a single Sigma rule file."""
    sigma = load_sigma_rule(input_path)
    
    print(f"\n{'='*60}")
    print(f"Converting: {input_path.name}")
    print(f"Title: {sigma.get('title', 'Unknown')}")
    print(f"{'='*60}")
    
    if output_format in ('falco', 'both', 'all'):
        print("\n--- Falco Rule ---")
        falco_output = sigma_to_falco(sigma, str(input_path))
        print(falco_output)
        
    if output_format in ('logql', 'both', 'all'):
        print("\n--- LogQL Alert Rule (Loki) ---")
        logql_output = sigma_to_logql_alert(sigma, str(input_path))
        print(yaml.dump(logql_output, default_flow_style=False))

    if output_format in ('logsql', 'all'):
        print("\n--- LogsQL Alert Rule (VictoriaLogs) ---")
        logsql_output = sigma_to_logsql_alert(sigma, str(input_path))
        print(yaml.dump(logsql_output, default_flow_style=False))


def convert_directory(input_dir: Path, output_format: str = 'both') -> None:
    """Convert all Sigma rules in a directory."""
    rules_found = sorted(
        path for path in input_dir.rglob('*')
        if path.suffix in ('.yml', '.yaml') and not path.name.startswith('converted_')
        and path.is_file()
    )
    failed = False
    
    if not rules_found:
        print(f"No Sigma rules found in {input_dir}")
        return
    
    print(f"\nFound {len(rules_found)} Sigma rules")
    
    all_falco_rules = []
    all_logql_rules = {'groups': []}
    all_logsql_rules = {'groups': []}
    
    for rule_path in rules_found:
        try:
            sigma = load_sigma_rule(rule_path)
            
            if output_format in ('falco', 'both', 'all'):
                all_falco_rules.append(sigma_to_falco(sigma, str(rule_path)))
                
            if output_format in ('logql', 'both', 'all'):
                logql_alert = sigma_to_logql_alert(sigma, str(rule_path))
                all_logql_rules['groups'].append(logql_alert)

            if output_format in ('logsql', 'all'):
                logsql_alert = sigma_to_logsql_alert(sigma, str(rule_path))
                all_logsql_rules['groups'].append(logsql_alert)
                
            print(f"  ✓ {rule_path.name}")
        except Exception as e:
            failed = True
            print(f"  ✗ {rule_path}: {e}", file=sys.stderr)
    
    if output_format in ('falco', 'both', 'all') and all_falco_rules:
        output_file = input_dir / 'converted_falco_rules.yaml'
        with open(output_file, 'w') as f:
            f.write(f"# Sigma rules converted to Falco format\n")
            f.write(f"# Generated: {datetime.now().isoformat()}\n")
            f.write(f"# Source: {input_dir}\n\n")
            f.write('\n'.join(all_falco_rules))
        print(f"\n✓ Falco rules saved to: {output_file}")
    
    if output_format in ('logql', 'both', 'all') and all_logql_rules['groups']:
        output_file = input_dir / 'converted_logql_alerts.yaml'
        with open(output_file, 'w') as f:
            f.write(f"# Sigma rules converted to LogQL alerts (Loki)\n")
            f.write(f"# Generated: {datetime.now().isoformat()}\n")
            f.write(f"# Source: {input_dir}\n\n")
            yaml.dump(all_logql_rules, f, default_flow_style=False)
        print(f"✓ LogQL alerts saved to: {output_file}")

    if output_format in ('logsql', 'all') and all_logsql_rules['groups']:
        output_file = input_dir / 'converted_logsql_alerts.yaml'
        with open(output_file, 'w') as f:
            f.write(f"# Sigma rules converted to LogsQL alerts (VictoriaLogs)\n")
            f.write(f"# Generated: {datetime.now().isoformat()}\n")
            f.write(f"# Source: {input_dir}\n\n")
            yaml.dump(all_logsql_rules, f, default_flow_style=False)
        print(f"✓ LogsQL alerts saved to: {output_file}")

    if failed:
        raise ValueError('Some Sigma rules could not be converted')


def main():
    parser = argparse.ArgumentParser(
        description='Convert Sigma rules to Falco rules, LogQL alerts (Loki), or LogsQL alerts (VictoriaLogs)'
    )
    parser.add_argument(
        'input',
        type=Path,
        help='Sigma rule file or directory'
    )
    parser.add_argument(
        '-o', '--output',
        choices=['falco', 'logql', 'logsql', 'both', 'all'],
        default='all',
        help='Output format: falco, logql (Loki), logsql (VictoriaLogs), both (falco+logql), all (default: all)'
    )
    
    args = parser.parse_args()
    
    if not args.input.exists():
        print(f"Error: {args.input} does not exist")
        sys.exit(1)
    
    try:
        if args.input.is_file():
            convert_file(args.input, args.output)
        elif args.input.is_dir():
            convert_directory(args.input, args.output)
        else:
            parser.error(f'{args.input} is not a file or directory')
    except (ValueError, yaml.YAMLError) as exc:
        parser.exit(1, f'{args.input}: {exc}\n')


if __name__ == '__main__':
    main()
