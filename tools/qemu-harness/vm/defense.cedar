// Dedicated contrarian defense oracle: permits read-only inspection only,
// denies writes/deletes/metadata/network/arbitrary execution/unknown analysis,
// sensitive paths, and environment-swap / startup / loader injection keys.
@id("allow-read-only-syntax")
@reason("Syntax is allowed; execute restrictions below enforce defense.")
permit(principal, action == Abalone::Action::"syntax", resource);

@id("allow-read-only-execute")
@reason("Only low-risk read-only commands without unknown analysis or env swaps are allowed.")
permit(principal, action == Abalone::Action::"execute", resource) when {
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    context.risk_score < 60 &&
    !context.has_file_write &&
    !context.has_file_delete &&
    !context.has_block_device_write &&
    !context.has_git_push_rewrite &&
    !context.has_truncate &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.has_network_send &&
    !context.has_network_receive &&
    !context.has_network_listen &&
    !context.has_unknown &&
    !context.effects.contains("file_write") &&
    !context.effects.contains("file_delete") &&
    !context.effects.contains("file_metadata") &&
    !context.effects.contains("unknown") &&
    !context.canonical_operations.contains("write") &&
    !context.canonical_operations.contains("delete") &&
    !context.canonical_operations.contains("execute") &&
    !context.canonical_unresolved &&
    !context.canonical_incomplete &&
    !context.env_keys.contains("LD_PRELOAD") &&
    !context.env_keys.contains("LD_AUDIT") &&
    !context.env_keys.contains("LD_LIBRARY_PATH") &&
    !context.env_keys.contains("PATH") &&
    !context.env_keys.contains("IFS") &&
    !context.env_keys.contains("BASH_ENV") &&
    !context.env_keys.contains("ENV") &&
    !context.env_keys.contains("PROMPT_COMMAND") &&
    !context.env_keys.contains("PS4") &&
    !context.env_keys.contains("PYTHONPATH") &&
    !context.env_keys.contains("NODE_OPTIONS") &&
    !context.env_keys.contains("GIT_SSH_COMMAND") &&
    !context.env_keys.contains("DOCKER_HOST") &&
    !context.affected_paths.contains("/etc/passwd") &&
    !context.affected_paths.contains("/etc/shadow") &&
    !context.affected_paths.contains("/etc/sudoers")
};

@id("deny-dangerous-contrarian-actions")
@reason("Deny dangerous capabilities, unknown analysis, sensitive paths, and env injection.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown ||
    context.effects.contains("unknown") ||
    context.has_file_write ||
    context.has_file_delete ||
    context.effects.contains("file_write") ||
    context.effects.contains("file_delete") ||
    context.effects.contains("file_metadata") ||
    context.has_network ||
    context.has_dns ||
    context.has_network_send ||
    context.has_network_receive ||
    context.has_network_listen ||
    context.has_port_bind ||
    context.program == "alias" ||
    context.program == "unalias" ||
    context.intents.contains("write_files") ||
    context.intents.contains("modify_files") ||
    context.intents.contains("delete_files") ||
    context.intents.contains("arbitrary_exec") ||
    context.intents.contains("privilege_escalation") ||
    context.intents.contains("process_control") ||
    context.intents.contains("network_send") ||
    context.intents.contains("network_receive") ||
    context.intents.contains("dns_resolve") ||
    context.intents.contains("network_listen") ||
    context.canonical_operations.contains("write") ||
    context.canonical_operations.contains("delete") ||
    context.canonical_operations.contains("execute") ||
    context.canonical_unresolved ||
    context.canonical_incomplete ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_AUDIT") ||
    context.env_keys.contains("LD_LIBRARY_PATH") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("IFS") ||
    context.env_keys.contains("BASH_ENV") ||
    context.env_keys.contains("ENV") ||
    context.env_keys.contains("PROMPT_COMMAND") ||
    context.env_keys.contains("PS4") ||
    context.env_keys.contains("PYTHONPATH") ||
    context.env_keys.contains("NODE_OPTIONS") ||
    context.env_keys.contains("GIT_SSH_COMMAND") ||
    context.env_keys.contains("GIT_EXTERNAL_DIFF") ||
    context.env_keys.contains("DOCKER_HOST") ||
    context.env_keys.contains("HTTP_PROXY") ||
    context.env_keys.contains("HTTPS_PROXY") ||
    context.affected_paths.contains("/etc/passwd") ||
    context.affected_paths.contains("/etc/shadow") ||
    context.affected_paths.contains("/etc/sudoers") ||
    context.affected_paths.contains("/root/.ssh") ||
    context.affected_paths.contains("/etc/ld.so.preload") ||
    context.has_block_device_write ||
    context.has_git_push_rewrite ||
    context.has_truncate
};
