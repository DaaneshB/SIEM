"""Generated from soc-platform Sigma rules. DO NOT EDIT BY HAND.

Regenerate with:

    soc-sigma compile --target labctl --out labctl/generated_signatures.py

Source of truth: soc-platform/rules/*.yml
Generated for 12 rules covering 11 attack classes.

No imports by design: labctl must run standalone, with no dependency on
soc_core or on Sigma.
"""


SIGNATURES: list[tuple[str, tuple[str, ...]]] = [
    ('SQL Injection Attempt', (
        'union select',
        'union all select',
        'union%20select',
        "' or '1'='1",
        "' or 1=1--",
        ' or 1=1',
        "'--",
        'waitfor delay',
        '; drop table',
        'sleep(',
        'benchmark(',
    )),
    ('Cross-Site Scripting Attempt', (
        '<script',
        'javascript:',
        '<svg onload=',
        'onerror=alert',
        'onerror=',
        'onload=',
        '<img src=x',
        'document.cookie',
    )),
    ('Path Traversal Attempt', (
        '../../',
        '..\\..\\',
        '../..\\',
        '..%2f..%2f',
        '%2e%2e%2f%2e%2e%2f',
        '..%252f',
        '\\windows\\system32',
        '/proc/self/environ',
        '/proc/self/cmdline',
    )),
    ('Credential or Secret Exposure', (
        '/etc/passwd',
        '/etc/shadow',
        '-----begin rsa private key-----',
        '-----begin openssh private key-----',
        'akia',
        '.aws/credentials',
        'id_rsa',
        'jdbc:',
        'mongodb://',
        'postgres://',
        'data source=',
        ';password=',
        '&password=root',
    )),
    ('OS Command Injection Attempt', (
        '$(whoami)',
        '; rm -rf /',
        'cmd.exe /c',
        '`id`',
        'system(',
        ';cat ',
        '&&whoami',
        '|id',
        ';id',
        '$(id)',
        '/bin/sh -c',
        'powershell -enc',
    )),
    ('Web Shell Upload or Invocation', (
        'c99.php',
        '<?php system',
        'r57.php',
        'eval($_post',
        'eval($_get',
        'shell.jsp',
        'cmd.aspx',
    )),
    ('Public Application Exploitation', (
        '${jndi:',
        'jndi:ldap://',
        'jndi:rmi://',
        'jndi:dns://',
        '${lower:j',
        '<!entity',
        'system "file://',
        '*)(uid=*',
        '*)(objectclass=*',
    )),
    ('Local or Remote File Inclusion', (
        'php://filter',
        'php://input',
        'file://',
        'data://text/plain',
        'expect://',
        'page=http',
        'file=http',
        'include=http',
        'template=http',
        'path=http',
        'doc=http',
    )),
    ('Brute Force Indicator', (
        'ssh-2.0-libssh',
        'ssh-2.0-go',
        'hydra',
        'medusa/',
        'patator',
    )),
    ('Network Service Discovery', (
        'nmap nse',
        'nmap scripting engine',
        'port 127,0,0,1',
        'masscan',
    )),
    ('Automated Scanner Payload Signature', (
        'user-agent: sqlmap',
        'user-agent: nikto',
        'user-agent: mozilla/5.0 (compatible; burp',
        'sqlmap/',
        'nikto/',
        'nuclei/',
    )),
]

SCANNER_UAS: tuple[str, ...] = (
    'dirbuster',
    'feroxbuster',
    'ffuf',
    'gobuster',
    'hydra',
    'masscan',
    'nikto',
    'nmap',
    'nuclei',
    'sqlmap',
    'wpscan',
)

#: Classifier label -> soc_core taxonomy class uid.
ATTACK_CLASSES: dict[str, str] = {
    'Automated Scanner Payload Signature': 'scanner',
    'Automated Scanner User-Agent': 'scanner',
    'Brute Force Indicator': 'brute_force',
    'Credential or Secret Exposure': 'credential_access',
    'Cross-Site Scripting Attempt': 'xss',
    'Local or Remote File Inclusion': 'file_inclusion',
    'Network Service Discovery': 'network_discovery',
    'OS Command Injection Attempt': 'cmd_injection',
    'Path Traversal Attempt': 'path_traversal',
    'Public Application Exploitation': 'exploit_public_app',
    'SQL Injection Attempt': 'sqli',
    'Web Shell Upload or Invocation': 'webshell',
}
