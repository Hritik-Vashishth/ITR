# Source explicitly in owner zsh. Never alters Homebrew or the installed executable.
itr_continuity_enable() {
  emulate -L zsh
  local root="$1" mode="${2-}" rc backup line
  [[ "$root" == /* && -f "$root/itr.py" && -f "$root/itr_continuity.py" ]] || { print -u2 'ITR: invalid candidate checkout'; return 1; }
  command python3 -B "$root/itr.py" relay --help >/dev/null || return 1
  if (( ${+aliases[itr]} || ${+galiases[itr]} )); then
    print -u2 'ITR: unknown alias; no shell change'; return 1
  fi
  if (( ${+functions[itr]} )) && [[ "${functions[itr]}" != *'No JDX test log found'* && "${functions[itr]}" != *'ITR_CONTINUITY_ROOT'* ]]; then
    print -u2 'ITR: unknown function; no shell change'; return 1
  fi
  typeset -g ITR_CONTINUITY_ROOT="$root"
  functions[itr]='command python3 -B "$ITR_CONTINUITY_ROOT/itr.py" "$@"'
  if [[ "$mode" == --persist ]]; then
    rc="${ZDOTDIR:-$HOME}/.zshrc"
    [[ ! -L "$rc" && ( ! -e "$rc" || -f "$rc" ) ]] || { print -u2 'ITR: startup file held'; return 1; }
    line="source ${(q)root}/enable-continuity.zsh ${(q)root}"
    if [[ -f "$rc" ]] && grep -Fqx -- "$line" "$rc"; then
      print 'ITR: startup hook already present'
    else
      if [[ -f "$rc" ]] && grep -Fq 'ITR_CONTINUITY_MANAGED_HOOK' "$rc"; then
        print -u2 'ITR: different managed hook exists; held'; return 1
      fi
      if [[ -f "$rc" ]]; then
        backup="$(mktemp "$HOME/.zshrc.itr-continuity.XXXXXXXX")" || return 1
        cp -p "$rc" "$backup" || return 1
        print "ITR startup backup: $backup"
      fi
      (umask 077; printf '\n# ITR_CONTINUITY_MANAGED_HOOK\n%s\n' "$line" >> "$rc") || return 1
    fi
  fi
  print 'ITR candidate command active'
}
itr_continuity_enable "$@"
