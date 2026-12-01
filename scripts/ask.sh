#!/usr/bin/env bash
# Shared yes/no prompt for the install and uninstall front ends.
#
# Source this file; do not execute it. Empty input uses the requested default,
# and the accepted answers are y/yes and n/no in any case.

ask_yes_no() {
  # ask_yes_no <question> <default y|n>; true when the answer is yes
  local question="$1" default="$2" reply hint
  case "$default" in
    [Yy]) default=y ;;
    *) default=n ;;
  esac
  if [[ ${ASSUME_YES:-0} -eq 1 ]]; then
    [[ "$default" == "y" ]]
    return
  fi
  if [[ "$default" == "y" ]]; then
    hint="Y/n"
  else
    hint="y/N"
  fi
  while true; do
    printf '%s [%s] ' "$question" "$hint" >&2
    read -r reply || reply=""
    reply="${reply//[[:space:]]/}"
    reply="${reply:-$default}"
    case "${reply,,}" in
      y|yes) return 0 ;;
      n|no) return 1 ;;
      *) printf 'Please answer y or n (Enter uses %s).\n' "$default" >&2 ;;
    esac
  done
}
