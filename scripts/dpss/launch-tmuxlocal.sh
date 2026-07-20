#!/bin/bash
set -e  # fail if any command fails

# This script runs an MPC program in N processes.
# Usage: scripts/launch-tmuxlocal.sh adkg/ipc.py conf/mpc/local

if [ $# -lt 2 ] ; then
    echo "usage: $0 <module.py> <conf>"
    echo "example: $0 adkg/ipc.py conf/mpc/local"
    exit 1
fi

if [ -z "$1" ]
  then
    echo "file to run not specified."
fi

if [ -z "$2" ]
  then
    echo "config file prefix not specified."
fi

if [ -z "$3" ]
  then
    echo "batch size not specified."
fi

if [ -z "$4" ]
  then
    echo "type not specified. GoSSamer-dpss or hbacss or GoSSamer-acss"
fi

if [ -z "$5" ]
  then
    echo "fault flag not specified. 0 or 1"
fi

# Change dir/file.py to dir.file
FILE_PATH=$1
DIRS=(${FILE_PATH//\// })
DOT_SEPARATED_PATH=$(IFS=. ; echo "${DIRS[*]}")
# MODULE_PATH=${DOT_SEPARATED_PATH: : -3}
MODULE_PATH=${DOT_SEPARATED_PATH%???}

NUM_NODES=$2
CONFIG_PATH="conf/dpss_ht_${NUM_NODES}/local"

BATCH_SIZE=$3

CMD="python3 -m ${MODULE_PATH}"
echo ">>> Command to be executed: '${CMD}'"

DPSS_TYPE=$4
FAULT_FLAG=$5

start_time=$(date +%s)
start_time=$((start_time+2))

# 创建日志目录
mkdir -p logs/${DPSS_TYPE}-${NUM_NODES}-${BATCH_SIZE}-${FAULT_FLAG}

# The following was used for launching a larger number
# of processes locally, with only a portion of them shown in tmux
for ID in $(seq 0 $((2*NUM_NODES+1)))
do
   echo
   ${CMD} -b ${BATCH_SIZE} -fault ${FAULT_FLAG} -d -f ${CONFIG_PATH}.${ID}.json -time $start_time > logs/${DPSS_TYPE}-${NUM_NODES}-${BATCH_SIZE}-${FAULT_FLAG}/logs-${ID}.log 2>&1 &
done

# sleep 3s
# if [ -z "$4" ]
#   then
#     set -x
#     rm -rf sharedata/
#     tmux new-session     "${CMD} -b ${BATCH_SIZE} -d -f ${CONFIG_PATH}.0.json -time $start_time; sh" \; \
#         splitw -h -p 50 "${CMD} -b ${BATCH_SIZE} -d -f ${CONFIG_PATH}.1.json -time $start_time; sh" \; \
#         splitw -v -p 66 "${CMD} -b ${BATCH_SIZE} -d -f ${CONFIG_PATH}.2.json -time $start_time; sh" \; \
#         splitw -v -p 50 "${CMD} -b ${BATCH_SIZE} -d -f ${CONFIG_PATH}.3.json -time $start_time; sh" \;
# fi