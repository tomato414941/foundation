#!/bin/sh
set -eu

: "${DEPLOY_API_TOKEN:?DEPLOY_API_TOKEN is required}"
: "${SSH_HOST:?SSH_HOST is required}"
: "${SSH_USER:?SSH_USER is required}"
SSH_PORT="${SSH_PORT:-22}"

ssh -p "$SSH_PORT" "${SSH_USER}@${SSH_HOST}" "echo deploy-check"
