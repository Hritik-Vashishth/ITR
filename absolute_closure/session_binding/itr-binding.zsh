# Source explicitly ONLY after pinned RC adapter in a disposable zsh.
# Intent: select the desired saved conversation in Chrome, then itr on.
[[ $# == 1 && "$1" == /* && -f "$1" && -n "$ITR_R2_PKG" &&
   -z "$ITR_R2_SCOPE" && -z "$ITR_BIND_SCRIPT" ]] || return 1
(( $+functions[itr] && $+functions[itr-on] && $+functions[itr-off] )) || return 1
typeset -g ITR_BIND_SCRIPT="$1" ITR_BIND_KEY='' ITR_BIND_SESSION='' ITR_BIND_EXP=0 ITR_BIND_DISABLED=0 ITR_BIND_PARENT="$ITR_R2_PARENT"
functions[_itr_binding_legacy]="$functions[itr]"
_itr_binding_call() {
  (unsetopt xtrace verbose; command python3 -I -B "$ITR_BIND_SCRIPT" "$@")
}
_itr_binding_parse() {
  command python3 -I -c 'import json,sys; r=json.load(sys.stdin); print(r[sys.argv[1]])' "$1"
}
_itr_binding_refresh() {
  [[ -n "$ITR_BIND_SESSION" && "$ITR_BIND_DISABLED" == 0 ]] || return 1
  if (( EPOCHSECONDS >= ITR_BIND_EXP )); then
    ITR_BIND_DISABLED=1
    itr-off >/dev/null 2>&1
    PROMPT=${PROMPT#"$ITR_R2_PREFIX"}
    return 1
  fi
  local record issue
  record=$(_itr_binding_call authorize "$ITR_BIND_KEY" "$ITR_BIND_SESSION" 2>/dev/null) || {
    # No stale ON on failure. Keep registration for explicit revocation.
    itr-off >/dev/null 2>&1
    PROMPT=${PROMPT#"$ITR_R2_PREFIX"}
    return 1
  }
  issue=$(print -r -- "$record" | _itr_binding_parse issue) || return 1
  [[ "$issue" == <2-> ]] || return 1
  if [[ -n "$ITR_R2_SCOPE" ]]; then
    [[ "$ITR_R2_ROUTE" == "Hritik-Vashishth/ITR-BRIDGE#$issue" ]] && itr-status >/dev/null
  else
    local remaining=$(( ITR_BIND_EXP - EPOCHSECONDS )) scope
    (( remaining > 0 && remaining <= 900 )) || return 1
    [[ "$PROMPT" != "$ITR_R2_PREFIX"* ]] || return 1
    scope=$(command python3 -I -B "$ITR_R2_PKG" lease-open "$ITR_R2_PARENT" Hritik-Vashishth/ITR-BRIDGE "$issue" "$$" --ttl "$remaining") || return 1
    [[ "$scope" == "$ITR_R2_PARENT"/lease-* && -d "$scope" ]] || return 1
    ITR_R2_SCOPE="$scope" ITR_R2_ROUTE="Hritik-Vashishth/ITR-BRIDGE#$issue" ITR_R2_START=$EPOCHSECONDS
    PROMPT="$ITR_R2_PREFIX$PROMPT"
  fi
}
itr() {
  case "${1-}" in
    on)
      (( $# == 1 )) || return 2
      if (( ITR_BIND_DISABLED )); then print -u2 "ITR held; finish itr off first"; return 2; fi
      if [[ -z "$ITR_BIND_SESSION" ]]; then
        local record
        record=$(_itr_binding_call register) || return 2
        ITR_BIND_KEY=$(print -r -- "$record" | _itr_binding_parse conversation) || return 2
        ITR_BIND_SESSION=$(print -r -- "$record" | _itr_binding_parse session) || return 2
        ITR_BIND_EXP=$(print -r -- "$record" | _itr_binding_parse expires) || return 2
        # Isolate old runtime's nonblocking parent-wide journal/lease lock.
        ITR_R2_PARENT=$(umask 077; command mktemp -d "$ITR_BIND_PARENT/binding.XXXXXXXX") || {
          ITR_BIND_DISABLED=1; return 2
        }
        print "ITR PENDING — use ITR RADIO in the selected conversation"
      fi
      _itr_binding_refresh && print "ITR PAIRED"
      return 0 ;;
    off)
      (( $# == 1 )) || return 2
      ITR_BIND_DISABLED=1
      itr-off || { PROMPT=${PROMPT#"$ITR_R2_PREFIX"}; return 2; }
      PROMPT=${PROMPT#"$ITR_R2_PREFIX"}
      if [[ -n "$ITR_BIND_SESSION" ]]; then
        _itr_binding_call revoke "$ITR_BIND_KEY" "$ITR_BIND_SESSION" >/dev/null || {
          print -u2 "ITR LOCAL OFF; remote revocation HELD (retry off or wait for expiry)"
          return 2
        }
      fi
      ITR_BIND_KEY='' ITR_BIND_SESSION='' ITR_BIND_EXP=0 ITR_BIND_DISABLED=0
      ITR_R2_PARENT="$ITR_BIND_PARENT" ;;
    status)
      (( $# == 1 )) || return 2
      if [[ -z "$ITR_BIND_SESSION" ]]; then print OFF; return 1; fi
      _itr_binding_refresh || { print "ITR UNPAIRED_OR_HELD"; return 2; }
      itr-status ;;
    send)
      (( $# == 3 )) || return 2
      _itr_binding_refresh || { print -u2 "ITR SEND HELD — unpaired or unavailable"; return 2; }
      # The original runtime still enforces reviewed-file SHA, privacy, lease
      # and journal. No generic legacy send bypass through this adapter.
      itr-send "$2" "$3" ;;
    *) print -u2 "Use itr on, off, status or send FILE SHA256"; return 2 ;;
  esac
}
_itr_binding_tick() {
  if [[ -n "$ITR_BIND_SESSION" ]]; then _itr_binding_refresh >/dev/null 2>&1; fi
  return 0
}
_itr_binding_exit() { itr off >/dev/null 2>&1; return 0; }
add-zsh-hook precmd _itr_binding_tick
add-zsh-hook zshexit _itr_binding_exit
