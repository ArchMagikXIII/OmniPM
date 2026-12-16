# fish completion for omni
complete -c omni -f
complete -c omni -n "__fish_use_subcommand" -a "search install translate detect info versions mappings update remove setup self-update version convert" -d "omni command"
complete -c omni -n "__fish_seen_subcommand_from search" -l local -d "Search local/native package manager"
complete -c omni -n "__fish_seen_subcommand_from search" -l native -d "Filter to detected native distro"
complete -c omni -n "__fish_seen_subcommand_from search" -l to -d "Target family"
complete -c omni -n "__fish_seen_subcommand_from install" -s y -l yes -d "Auto confirm"
complete -c omni -n "__fish_seen_subcommand_from install" -l dry-run -d "Show command only"
complete -c omni -n "__fish_seen_subcommand_from install" -s U -l source-url -d "Build/install from source URL"
complete -c omni -n "__fish_seen_subcommand_from install" -l system -d "System-wide source install"
complete -c omni -n "__fish_seen_subcommand_from translate" -l from -d "Source ecosystem"
complete -c omni -n "__fish_seen_subcommand_from translate" -l to -d "Target ecosystem"
complete -c omni -n "__fish_seen_subcommand_from translate" -l profile -a "default dev runtime"
complete -c omni -n "__fish_seen_subcommand_from remove" -s U -l url -d "Remove by URL or recent"
