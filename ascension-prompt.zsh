# Explicitly source in a disposable zsh or owner-authorized session only.
# No startup-file edits, network, command capture, or service activation.
if [[ -z ${ZSH_VERSION-} ]]; then return 1; fi
if (( ${+functions[itr-on]} || ${+functions[itr-off]} || ${+functions[itr-status]} || ${+functions[itr-local]} || ${+aliases[itr-on]} || ${+aliases[itr-off]} || ${+aliases[itr-status]} || ${+aliases[itr-local]} )); then
  print -u2 'ITR: existing lifecycle functions; held'; return 1
fi
[[ $# == 1 && "$1" == /* && -f "$1" ]] || return 1
typeset -g ITR_ASCENSION_PACKAGE="$1"
typeset -g ITR_ASCENSION_ENABLED=0
typeset -g ITR_ASCENSION_PREFIX='%F{green}{ITR:ON}%f'
itr-on() {
  if (( ITR_ASCENSION_ENABLED )); then return 0; fi
  if [[ "$PROMPT" == "$ITR_ASCENSION_PREFIX"* ]]; then return 1; fi
  command python3 -B "$ITR_ASCENSION_PACKAGE" version >/dev/null || return 1
  PROMPT="$ITR_ASCENSION_PREFIX$PROMPT"
  ITR_ASCENSION_ENABLED=1
}
itr-off() {
  if (( ! ITR_ASCENSION_ENABLED )); then return 0; fi
  if [[ "$PROMPT" != "$ITR_ASCENSION_PREFIX"* ]]; then
    ITR_ASCENSION_ENABLED=0; return 1
  fi
  PROMPT=${PROMPT#"$ITR_ASCENSION_PREFIX"}
  ITR_ASCENSION_ENABLED=0
}
itr-status() {
  if (( ITR_ASCENSION_ENABLED )) && [[ "$PROMPT" == "$ITR_ASCENSION_PREFIX"* ]]; then
    print 'ON (local candidate; not connectivity)'
  else
    print 'OFF'
  fi
}
itr-local() {
  if (( ! ITR_ASCENSION_ENABLED )) || [[ "$PROMPT" != "$ITR_ASCENSION_PREFIX"* ]]; then return 1; fi
  command python3 -B "$ITR_ASCENSION_PACKAGE" relay "$@"
}
