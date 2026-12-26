# bash completion for omni
_omni_completions() {
  local cur prev cmds sub
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="search install translate detect info versions mappings update upgrade repo remove setup self-update version convert base-provides"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
    return 0
  fi
  sub="${COMP_WORDS[1]}"
  case "${sub}" in
    install)
      COMPREPLY=( $(compgen -W "--from --to --manager --profile --deb --rpm --xbps --arch --aur --out --root --prefix --system --json --dry-run --yes -y -U --source-url --force --allow-base" -- "${cur}") )
      ;;
    convert)
      COMPREPLY=( $(compgen -W "--out --deb --rpm --xbps --arch --target --install --root --yes -y --force" -- "${cur}") )
      ;;
    base-provides)
      COMPREPLY=( $(compgen -W "--manager --root --output --db" -- "${cur}") )
      ;;
    translate)
      COMPREPLY=( $(compgen -W "--from --to --profile --offline --verify --json" -- "${cur}") )
      ;;
    search)
      COMPREPLY=( $(compgen -W "--to --native --local --manager --limit --json" -- "${cur}") )
      ;;
    update)
      COMPREPLY=( $(compgen -W "--yes -y" -- "${cur}") )
      ;;
    upgrade)
      COMPREPLY=( $(compgen -W "--plan --yes -y --root --repo --key --adopt --rollback --force" -- "${cur}") )
      ;;
    repo)
      COMPREPLY=( $(compgen -W "list add remove --root" -- "${cur}") )
      ;;
  esac
  return 0
}
complete -F _omni_completions omni
