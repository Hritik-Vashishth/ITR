# Explicit source in a disposable or separately authorized zsh only.
[[ -n ${ZSH_VERSION-} && $# == 2 && "$1" == /* && -f "$1" && "$2" == /* ]] || return 1
for _itr_name in itr _itr_rc_refresh itr-on itr-off itr-status itr-send _itr_r2_tick _itr_r2_exit; do
  (( ${+functions[$_itr_name]} || ${+aliases[$_itr_name]} || ${+galiases[$_itr_name]} )) && return 1
done
unset _itr_name
zmodload zsh/datetime || return 1
autoload -Uz add-zsh-hook
typeset -g ITR_R2_PKG="$1" ITR_R2_PARENT="$2" ITR_R2_SCOPE='' ITR_R2_ROUTE='' ITR_R2_PREFIX='%F{#39ff14}{ITR:ON}%f ' ITR_R2_START=0 ITR_R2_TTL=900
itr-on() {
  [[ $# == 2 ]] || return 1
  if [[ -n "$ITR_R2_SCOPE" ]]; then
    [[ "$ITR_R2_ROUTE" == "$1#$2" ]] && itr-status >/dev/null; return $?
  fi
  [[ "$PROMPT" != "$ITR_R2_PREFIX"* ]] || return 1
  local scope
  scope=$(command python3 -B "$ITR_R2_PKG" lease-open "$ITR_R2_PARENT" "$1" "$2" "$$") || return 1
  [[ "$scope" == "$ITR_R2_PARENT"/lease-* && -d "$scope" ]] || return 1
  ITR_R2_SCOPE="$scope" ITR_R2_ROUTE="$1#$2" ITR_R2_START=$EPOCHSECONDS
  PROMPT="$ITR_R2_PREFIX$PROMPT"
}
itr-off() {
  [[ -n "$ITR_R2_SCOPE" ]] || return 0
  command python3 -B "$ITR_R2_PKG" lease-close "$ITR_R2_SCOPE" >/dev/null || return 1
  ITR_R2_SCOPE=''
  PROMPT=${PROMPT#"$ITR_R2_PREFIX"}
}
itr-status() {
  [[ -n "$ITR_R2_SCOPE" ]] || { print OFF; return 1; }
  local lease_state
  lease_state=$(command python3 -B "$ITR_R2_PKG" lease-status "$ITR_R2_SCOPE") || return 1
  print -r -- "$lease_state"
  if [[ "$lease_state" != *'"active": true'* ]]; then itr-off; return 1; fi
}
itr-send() {
  [[ -n "$ITR_R2_SCOPE" && "$PROMPT" == "$ITR_R2_PREFIX"* && $# == 2 ]] || return 1
  (
    unsetopt xtrace verbose
    umask 077
    if [[ -z "${GH_TOKEN:-}" ]]; then
      GH_TOKEN=$(command gh auth token --hostname github.com) || exit 1
    fi
    [[ -n "$GH_TOKEN" ]] || exit 1
    export GH_TOKEN
    command python3 -I -B "$ITR_R2_PKG" native-send "$ITR_R2_SCOPE" "$1" "$2" --reviewed
  )
}
_itr_r2_tick() {
  if [[ -n "$ITR_R2_SCOPE" ]] && (( EPOCHSECONDS < ITR_R2_START || EPOCHSECONDS >= ITR_R2_START + ITR_R2_TTL )); then itr-off; fi
  return 0
}
_itr_r2_exit() { itr-off; return 0; }
add-zsh-hook precmd _itr_r2_tick
add-zsh-hook zshexit _itr_r2_exit

# Explicit route binding; no ambient capture or startup mutation.
typeset -g ITR_RC_REPO='Hritik-Vashishth/ITR-BRIDGE' ITR_RC_ISSUE=1
itr() {
  case "${1-}" in
    on) shift; if (( $# == 0 )); then itr-on "$ITR_RC_REPO" "$ITR_RC_ISSUE"; else itr-on "$@"; fi ;;
    off) shift; (( $# == 0 )) && itr-off ;;
    status) shift; (( $# == 0 )) && itr-status ;;
    send) shift; itr-send "$@" ;;
    *) command python3 -I -B "$ITR_R2_PKG" legacy "$@" ;;
  esac
}
# Refresh authorization at each prompt; hide indicator on failed status.
_itr_rc_refresh() {
  if [[ -n "$ITR_R2_SCOPE" ]]; then
    if ! itr-status >/dev/null 2>&1; then
      PROMPT=${PROMPT#"$ITR_R2_PREFIX"}
    fi
  fi
  return 0
}
add-zsh-hook precmd _itr_rc_refresh
