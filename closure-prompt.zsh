# Explicit source only; no startup edits, no hooks, no background capture.
[[ -n ${ZSH_VERSION-} && $# == 2 && "$1" == /* && -f "$1" && "$2" == /* ]] || return 1
if (( ${+functions[itr-on]} || ${+functions[itr-off]} || ${+functions[itr-status]} || ${+functions[itr-send]} || ${+aliases[itr-on]} || ${+aliases[itr-off]} || ${+aliases[itr-status]} || ${+aliases[itr-send]} || ${+galiases[itr-on]} || ${+galiases[itr-off]} || ${+galiases[itr-status]} || ${+galiases[itr-send]} )); then return 1; fi
typeset -g ITR_CLOSURE_PACKAGE="$1" ITR_CLOSURE_PARENT="$2" ITR_CLOSURE_SCOPE='' ITR_CLOSURE_REPO='' ITR_CLOSURE_ISSUE='' ITR_CLOSURE_PREFIX='%F{green}{ITR:ON}%f'
itr-on() {
  [[ $# == 2 ]] || return 1
  if [[ -n "$ITR_CLOSURE_SCOPE" ]]; then
    [[ "$1" == "$ITR_CLOSURE_REPO" && "$2" == "$ITR_CLOSURE_ISSUE" && "$PROMPT" == "$ITR_CLOSURE_PREFIX"* ]]; return $?
  fi
  [[ "$PROMPT" != "$ITR_CLOSURE_PREFIX"* ]] || return 1
  local scope
  scope=$(command python3 -B "$ITR_CLOSURE_PACKAGE" open "$ITR_CLOSURE_PARENT" "$1" "$2") || return 1
  [[ "$scope" == "$ITR_CLOSURE_PARENT"/scope-* && -d "$scope" ]] || return 1
  ITR_CLOSURE_SCOPE="$scope" ITR_CLOSURE_REPO="$1" ITR_CLOSURE_ISSUE="$2"
  PROMPT="$ITR_CLOSURE_PREFIX$PROMPT"
}
itr-off() {
  [[ -n "$ITR_CLOSURE_SCOPE" ]] || return 0
  command python3 -B "$ITR_CLOSURE_PACKAGE" close "$ITR_CLOSURE_SCOPE" >/dev/null || return 1
  ITR_CLOSURE_SCOPE=''
  [[ "$PROMPT" == "$ITR_CLOSURE_PREFIX"* ]] || return 1
  PROMPT=${PROMPT#"$ITR_CLOSURE_PREFIX"}
}
itr-status() {
  [[ -n "$ITR_CLOSURE_SCOPE" ]] || { print OFF; return 0; }
  command python3 -B "$ITR_CLOSURE_PACKAGE" status "$ITR_CLOSURE_SCOPE"
}
itr-send() {
  [[ -n "$ITR_CLOSURE_SCOPE" && "$PROMPT" == "$ITR_CLOSURE_PREFIX"* && $# == 2 ]] || return 1
  command python3 -B "$ITR_CLOSURE_PACKAGE" send "$ITR_CLOSURE_SCOPE" "$1" "$2" --reviewed
}
