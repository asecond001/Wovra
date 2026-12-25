#!/bin/sh
# Stand-in for a wovrad that will not start, used only by verify-desktop.sh.
echo "wovrad: ERR_WORKSPACE_REBIND_REQUIRED: this is not the directory the workspace is bound to" >&2
exit 1
