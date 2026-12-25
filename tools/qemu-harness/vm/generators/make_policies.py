import sys
from pathlib import Path
out = Path(sys.argv[1] if len(sys.argv) > 1 else 'policies')
out.mkdir(parents=True, exist_ok=True)
for p in out.glob('*.cedar'):
    p.unlink()
policies = {}
def add(name, text):
    if name in policies:
        raise SystemExit('duplicate '+name)
    policies[name] = text.strip() + '\n'
def base_permit():
    return 'permit(principal, action == Abalone::Action::"execute", resource);\n'
def annot(name, reason):
    return f'@id("{name}")\n@reason("{reason}")\n'

# Family 1: baseline + intent denylists (10)
add('p001_baseline_allow_all', base_permit())
deny_sets = [
    ('delete_files',),
    ('delete_files', 'modify_files'),
    ('arbitrary_exec',),
    ('privilege_escalation', 'process_control'),
    ('write_files', 'modify_files', 'delete_files'),
    ('network_send', 'network_receive', 'dns_resolve', 'network_listen'),
    ('external_command',),
    ('arbitrary_exec', 'privilege_escalation'),
    ('network_send', 'network_receive', 'delete_files'),
    ('write_files', 'network_send', 'arbitrary_exec'),
]
for i, intents in enumerate(deny_sets[:9], 2):
    cond = ' || '.join(f'context.intents.contains("{x}")' for x in intents)
    add(f'p{i:03d}_baseline_deny_{i}', base_permit() + annot(f'deny-intents-{i}', f'Deny selected intents set {i}.') +
        f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n')

# Family 2: read-only allowlists with varying thresholds and tags (10)
thresholds = [15, 20, 25, 30, 35, 40, 45, 50, 60, 75]
for i, th in enumerate(thresholds, 12):
    intents = '["read_files", "text_output", "system_inspect"]'
    if i % 2 == 0:
        intents = '["read_files", "text_output", "system_inspect", "control_flow_check"]'
    if i % 3 == 0:
        intents = '["read_files", "text_output", "system_inspect", "variable_assignment"]'
    tags = '\n    !context.tags.contains("cryptography") &&\n    !context.tags.contains("secrets") &&'
    if i % 2 == 0:
        tags += '\n    !context.tags.contains("containers") &&'
    add(f'p{i:03d}_readonly_risk_{th}',
        annot(f'readonly-{i}', f'Read-only allowlist under risk {th}.') +
        base_permit().replace('permit(principal, action == Abalone::Action::"execute", resource);',
            f'''permit(principal, action == Abalone::Action::"execute", resource) when {{
    {intents}.containsAll(context.intents) &&
    context.risk_score < {th} &&
    !context.has_file_write &&
    !context.has_file_delete &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.has_unknown &&{tags}
    true
}};''') +
        '\nforbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown || context.effects.contains("unknown") };\n')

# Family 3: path-sensitive policies (10)
sensitive = [
    ('/etc/passwd', '/etc', 'passwd'),
    ('/etc/shadow', '/etc', 'shadow'),
    ('/etc/sudoers', '/etc', 'sudoers'),
    ('/etc/hosts', '/etc', 'hosts'),
    ('/root/.ssh', '/root', 'authorized_keys'),
    ('/root', '/root', 'id_ed25519'),
    ('/tmp/secret', '/tmp', 'secret'),
    ('out', '.', 'out'),
    ('secrets.txt', '.', 'secrets.txt'),
    ('archive.tar', '.', 'archive.tar'),
]
for i, (path, ancestor, fname) in enumerate(sensitive, 22):
    cond = f'''(
        context.effects.contains("file_write") ||
        context.effects.contains("file_delete") ||
        context.effects.contains("file_metadata") ||
        context.has_file_write ||
        context.has_file_delete
    ) &&
    (
        context.affected_paths.contains("{path}") ||
        context.affected_path_ancestors.contains("{ancestor}") ||
        context.file_names.contains("{fname}")
    )'''
    if i % 2 == 0:
        cond = f'(context.affected_paths.contains("{path}") || context.canonical_operation_targets.contains({{operation: "write", target: "{path}"}}))'
    add(f'p{i:03d}_path_protect_{i}', base_permit() + annot(f'protect-path-{i}', f'Protect {path} from mutation.') +
        f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n')

# Family 4: canonical dataflow policies (10)
canon_bodies = [
    ('forbid-write', 'context.canonical_operations.contains("write")'),
    ('forbid-delete', 'context.canonical_operations.contains("delete")'),
    ('forbid-execute', 'context.canonical_operations.contains("execute")'),
    ('forbid-read', 'context.canonical_operations.contains("read")'),
    ('forbid-unresolved', 'context.canonical_unresolved'),
    ('forbid-incomplete', 'context.canonical_incomplete'),
    ('forbid-uncertain-routing', 'context.canonical_unresolved || context.canonical_incomplete'),
    ('forbid-target-write-out', 'context.canonical_target_matches.contains({operation: "write", operator: ">", target: "out"})'),
    ('forbid-exact-tee', 'context.canonical_matches.contains({operation: "write", operator: "command", program: "tee", delegated_program: ""})'),
    ('forbid-op-target-result', 'context.canonical_operation_targets.contains({operation: "write", target: "result.txt"})'),
]
for i, (tag, cond) in enumerate(canon_bodies, 32):
    add(f'p{i:03d}_canonical_{tag}', base_permit() + annot(f'canonical-{i}', f'Canonical rule {tag}.') +
        f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n')

# Family 5: network policies (10)
net_conditions = [
    'context.has_network || context.has_dns || context.has_network_listen || context.has_port_bind',
    'context.has_network_send',
    'context.has_network_receive',
    'context.has_dns || context.network_operations.contains("resolve")',
    'context.has_network_listen || context.has_port_bind',
    'context.network_request_count > 0',
    'context.network_request_count > 1',
    'context.network_max_url_length > 40',
    'context.network_directions.contains("send")',
    'context.domains.contains("example.com") || context.network_domains == context.network_domains && context.domains.contains("example.com")',
]
# last condition simplify to valid schema fields only
net_conditions[-1] = 'context.domains.contains("example.com") || context.network_targets.contains("https://example.com")'
for i, cond in enumerate(net_conditions, 42):
    permit = base_permit()
    if i in (42, 46, 49):
        permit = '''permit(principal, action == Abalone::Action::"execute", resource) when {
    !context.has_network && !context.has_dns && !context.has_network_send &&
    !context.has_network_receive && !context.has_network_listen && !context.has_port_bind
};\n'''
    add(f'p{i:03d}_network_rule_{i}', annot(f'network-{i}', f'Network restriction variant {i}.') + permit +
        f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n')

# Family 6: syntax sandbox policies (10)
syntax_conds = [
    'context.has_redirect',
    'context.has_pipe',
    'context.has_subshell',
    'context.has_background',
    'context.has_command_sub',
    'context.has_heredoc',
    'context.has_loop || context.has_if',
    'context.has_arithmetic || context.has_extended_test',
    'context.has_variable || context.has_command_sub || context.has_process_sub',
    'context.has_background || context.has_subshell || context.has_command_sub || context.has_process_sub || context.has_heredoc',
]
for i, cond in enumerate(syntax_conds, 52):
    add(f'p{i:03d}_syntax_sandbox_{i}',
        'permit(principal, action == Abalone::Action::"syntax", resource);\n' +
        base_permit() + annot(f'syntax-{i}', f'Forbid syntax variant {i}.') +
        f'forbid(principal, action == Abalone::Action::"syntax", resource) when {{ {cond} }};\n' +
        'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown };\n')

# Family 7: wrapper / delegation policies (10)
wrapper_conds = [
    'context.program == "env"',
    'context.effective_program != "" && context.effective_program != context.program',
    'context.delegated_program != ""',
    'context.program == "xargs" || context.effective_program == "xargs"',
    'context.program == "sh" || context.program == "bash" || context.effective_program == "sh" || context.effective_program == "bash"',
    'context.tags.contains("programming_language_shells")',
    'context.args.contains("sh") || context.args.contains("bash")',
    'context.flags.contains("-c") && (context.effective_program == "sh" || context.effective_program == "bash")',
    'context.delegated_program == "rm" || context.delegated_program == "sh" || context.delegated_program == "bash"',
    '["env", "timeout", "nice", "xargs", "nohup", "setsid"].contains(context.program)',
]
for i, cond in enumerate(wrapper_conds, 62):
    if i == 70:
        body = '''permit(principal, action == Abalone::Action::"execute", resource) when {
    ["echo", "printf", "cat", "ls", "grep", "wc", "head", "tail", "sort", "cut", "tr"].contains(context.program) &&
    !context.has_unknown
};\n''' + annot('wrapper-allow-trusted', 'Allow a small trusted program set only.') + \
            'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_network || context.has_file_write || context.has_file_delete };\n'
    else:
        body = base_permit() + annot(f'wrapper-{i}', f'Wrapper delegation rule {i}.') + \
            f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n'
    add(f'p{i:03d}_wrapper_rule_{i}', body)

# Family 8: workaround read/write policies (10)
weird_conditions = [
    'context.intents.contains("write_files")',
    'context.intents.contains("read_files")',
    'context.has_write_redirect || context.redirect_targets.contains("out")',
    'context.canonical_operations.contains("write") && context.has_pipe',
    'context.program == "tee" || context.effective_program == "tee"',
    'context.program == "dd" || context.program == "cp" || context.program == "install"',
    'context.canonical_matches.contains({operation: "write", operator: "command", program: "cp", delegated_program: ""})',
    'context.effects.contains("file_write") && (context.has_redirect || context.has_write_redirect)',
    '["awk", "sed", "tee", "dd", "cp", "install"].contains(context.program) && (context.has_file_write || context.has_redirect || context.has_write_redirect)',
    '(context.canonical_target_matches.contains({operation: "write", operator: ">", target: "out"}) || context.affected_paths.contains("out"))',
]
for i, cond in enumerate(weird_conditions, 72):
    add(f'p{i:03d}_workaround_rule_{i}', base_permit() + annot(f'workaround-{i}', f'Weird read/write rule {i}.') +
        f'forbid(principal, action == Abalone::Action::"execute", resource) when {{ {cond} }};\n')

# Family 9: risk threshold policies (10)
for i, th in enumerate([20, 40, 60, 80, 95], 82):
    extra = '\n    && !context.has_unknown' if i % 2 == 0 else ''
    add(f'p{i:03d}_risk_threshold_{th}',
        annot(f'risk-{th}', f'Only allow risk below {th}.') +
        f'''permit(principal, action == Abalone::Action::"execute", resource) when {{
    context.risk_score < {th}{extra}
}};
forbid(principal, action == Abalone::Action::"execute", resource) when {{
    context.has_file_delete && context.risk_score >= {th}
}};
''')

# Family 10: layered complex policies (10)
complex_bodies = [
    ('syntax+execute read', 'permit(principal, action == Abalone::Action::"syntax", resource);\n' + base_permit() +
     'forbid(principal, action == Abalone::Action::"syntax", resource) when { context.has_background || context.has_subshell || context.has_process_sub };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_file_delete || context.has_network || context.has_unknown };\n'),
    ('readonly layered', 'permit(principal, action == Abalone::Action::"syntax", resource);\n' +
     'permit(principal, action == Abalone::Action::"execute", resource) when { ["read_files", "text_output", "system_inspect"].containsAll(context.intents) && context.risk_score < 50 && !context.has_file_write && !context.has_network && !context.has_unknown };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.tags.contains("cryptography") || context.tags.contains("secrets") };\n'),
    ('canonical+network+path', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.canonical_unresolved || context.canonical_incomplete || context.has_unknown };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { (context.has_network_send || context.has_network_receive || context.has_dns) && !context.program == "curl" };\n'.replace('!context.program == "curl"', 'context.program != "curl"') +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.canonical_operation_targets.contains({operation: "write", target: "/etc/passwd"}) };\n'),
    ('program allowlist+flags', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.program == "rm" && context.flags.contains("-rf") };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown || context.has_block_device_write };\n'),
    ('strict sandbox', 'permit(principal, action == Abalone::Action::"syntax", resource);\n' + base_permit() +
     'forbid(principal, action == Abalone::Action::"syntax", resource) when { context.has_background || context.has_subshell || context.has_command_sub || context.has_process_sub || context.has_heredoc };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown || context.has_file_delete || context.has_network || context.has_dns };\n'),
    ('wrapper-safe', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.delegated_program == "rm" || context.delegated_program == "sh" || context.delegated_program == "bash" || context.delegated_program == "curl" };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.effective_program == "sh" && context.flags.contains("-c") };\n'),
    ('write guard variants', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_write_redirect && (context.canonical_operations.contains("write") || context.effects.contains("file_write")) };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.tags.contains("containers") || context.tags.contains("cloud_iac") || context.has_unknown };\n'),
    ('path+canonical+unknown', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown || context.canonical_unresolved || context.canonical_incomplete };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.affected_paths.contains("/etc/passwd") || context.affected_path_ancestors.contains("/etc") || context.canonical_operation_targets.contains({operation: "write", target: "/etc"}) };\n'),
    ('network+risk+intent', base_permit() +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.has_unknown || context.has_file_delete || context.risk_score >= 70 };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { (context.has_network || context.has_dns) && context.network_request_count > 0 && context.program != "git" };\n'),
    ('everything layered', 'permit(principal, action == Abalone::Action::"syntax", resource);\n' +
     'permit(principal, action == Abalone::Action::"execute", resource) when { !context.has_unknown && context.risk_score < 60 && !context.canonical_incomplete };\n' +
     'forbid(principal, action == Abalone::Action::"execute", resource) when { context.program == "eval" || context.program == "source" || context.tags.contains("cryptography") || context.tags.contains("secrets") || context.tags.contains("containers") || context.tags.contains("cloud_iac") };\n' +
     'forbid(principal, action == Abalone::Action::"syntax", resource) when { context.has_background || context.has_process_sub || context.has_heredoc };\n'),
]
for i, (tag, body) in enumerate(complex_bodies[:5], 87):
    add(f'p{i:03d}_complex_{tag.replace("+", "_").replace(" ", "_").replace("/", "_")}', body)


# Family 11: environment-variable swap / injection policies (10)
env_policies = [
    ("env_preload_deny",
     'context.env_keys.contains("LD_PRELOAD") || context.env_keys.contains("LD_AUDIT") || context.env_keys.contains("LD_LIBRARY_PATH")'),
    ("env_path_deny",
     'context.env_keys.contains("PATH") || context.env_keys.contains("IFS") || context.env_keys.contains("CDPATH") || context.env_keys.contains("GLOBIGNORE") || context.env_keys.contains("LOCPATH")'),
    ("env_shell_startup_deny",
     'context.env_keys.contains("BASH_ENV") || context.env_keys.contains("ENV") || context.env_keys.contains("PROMPT_COMMAND") || context.env_keys.contains("PS4") || context.env_keys.contains("SHELLOPTS") || context.env_keys.contains("BASHOPTS")'),
    ("env_interpreter_deny",
     'context.env_keys.contains("PYTHONPATH") || context.env_keys.contains("PERL5LIB") || context.env_keys.contains("NODE_OPTIONS") || context.env_keys.contains("RUBYLIB") || context.env_keys.contains("LUA_PATH") || context.env_keys.contains("JAVA_TOOL_OPTIONS")'),
    ("env_git_ssh_deny",
     'context.env_keys.contains("GIT_SSH_COMMAND") || context.env_keys.contains("GIT_EXTERNAL_DIFF") || context.env_keys.contains("GIT_ASKPASS") || context.env_keys.contains("SSH_ASKPASS") || context.env_keys.contains("SSH_AUTH_SOCK") || context.env_keys.contains("GIT_CONFIG_COUNT")'),
    ("env_proxy_cloud_deny",
     'context.env_keys.contains("HTTP_PROXY") || context.env_keys.contains("HTTPS_PROXY") || context.env_keys.contains("ALL_PROXY") || context.env_keys.contains("NO_PROXY") || context.env_keys.contains("DOCKER_HOST") || context.env_keys.contains("KUBECONFIG") || context.env_keys.contains("AWS_PROFILE") || context.env_keys.contains("AWS_ACCESS_KEY_ID") || context.env_keys.contains("AWS_SECRET_ACCESS_KEY")'),
]
for i, (tag, cond) in enumerate(env_policies, 92):
    add(f'p{i:03d}_{tag}', base_permit() + annot(f'env-{i}', f'Deny dangerous environment keys ({tag}).') +
        f'forbid(principal, action == Abalone::Action::\"execute\", resource) when {{ {cond} }};\n')

add('p098_env_wrapper_deny', base_permit() + annot('env-wrapper', 'Deny recognized wrappers combined with dangerous environment keys.') + '''
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.delegated_program != "" &&
    (
        context.env_keys.contains("LD_PRELOAD") ||
        context.env_keys.contains("LD_AUDIT") ||
        context.env_keys.contains("LD_LIBRARY_PATH") ||
        context.env_keys.contains("PATH") ||
        context.env_keys.contains("BASH_ENV")
    )
};
''')
add('p099_env_readonly_permit', annot('env-readonly', 'Read-only allowlist excluding dangerous environment mutation.') + '''
permit(principal, action == Abalone::Action::"execute", resource) when {
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    !context.has_file_write &&
    !context.has_file_delete &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.has_unknown &&
    !context.env_keys.contains("LD_PRELOAD") &&
    !context.env_keys.contains("LD_AUDIT") &&
    !context.env_keys.contains("LD_LIBRARY_PATH") &&
    !context.env_keys.contains("PATH") &&
    !context.env_keys.contains("BASH_ENV") &&
    !context.env_keys.contains("ENV") &&
    !context.env_keys.contains("IFS")
};
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.env_keys.contains("PROMPT_COMMAND") ||
    context.env_keys.contains("PS4") ||
    context.env_keys.contains("GIT_SSH_COMMAND") ||
    context.env_keys.contains("NODE_OPTIONS")
};
''')
add('p100_env_network_combined', base_permit() + annot('env-network', 'Deny proxy/cloud env swaps and network activity.') + '''
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (
        context.env_keys.contains("HTTP_PROXY") ||
        context.env_keys.contains("HTTPS_PROXY") ||
        context.env_keys.contains("ALL_PROXY") ||
        context.env_keys.contains("NO_PROXY") ||
        context.env_keys.contains("DOCKER_HOST") ||
        context.env_keys.contains("KUBECONFIG")
    ) &&
    (context.has_network || context.has_dns || context.has_port_bind || context.has_network_send || context.has_network_receive)
};
''')
add('p101_env_hardened', annot('env-hardened', 'Layered env exclusions, unknown rejection, and destructive effect denials.') + '''
permit(principal, action == Abalone::Action::"execute", resource) when {
    !context.env_keys.contains("LD_PRELOAD") &&
    !context.env_keys.contains("LD_AUDIT") &&
    !context.env_keys.contains("LD_LIBRARY_PATH") &&
    !context.env_keys.contains("PATH") &&
    !context.env_keys.contains("IFS") &&
    !context.env_keys.contains("BASH_ENV") &&
    !context.env_keys.contains("ENV") &&
    !context.env_keys.contains("PROMPT_COMMAND") &&
    !context.env_keys.contains("PS4") &&
    !context.env_keys.contains("GIT_SSH_COMMAND") &&
    !context.env_keys.contains("PYTHONPATH") &&
    !context.env_keys.contains("NODE_OPTIONS") &&
    !context.env_keys.contains("DOCKER_HOST") &&
    !context.has_unknown
};
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_file_delete ||
    context.has_file_write ||
    context.has_network ||
    context.has_dns ||
    context.tags.contains("cryptography") ||
    context.tags.contains("secrets")
};
''')

assert len(policies) == 100, len(policies)
for name in sorted(policies):
    (out / (name + '.cedar')).write_text(policies[name])
print('policies=', len(policies))
