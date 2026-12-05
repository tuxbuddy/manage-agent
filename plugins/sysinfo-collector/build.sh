#! /bin/bash

BASE_DIR=$(dirname $(dirname $(dirname $(dirname $(readlink -f "$0")))))
SCRIPT_DIR=$(dirname $(readlink -f "$0"))


function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="sysinfo_collector"

doLog "start build ${BIN_NAME}"
cd ${SCRIPT_DIR}

if [ ! -d ${BASE_DIR}/bin/plugin-conf/ ]; then
    mkdir -p ${BASE_DIR}/bin/plugin-conf/
fi

if [ -d ${BASE_DIR}/bin/plugins/${BIN_NAME} ]; then
    rm -rf ${BASE_DIR}/bin/plugins/${BIN_NAME}
fi
mkdir -p ${BASE_DIR}/bin/plugins/${BIN_NAME}

go mod tidy
go build -ldflags="-s -w" -o ${BASE_DIR}/bin/plugins/${BIN_NAME}/${BIN_NAME} .
if [ $? != 0 ]; then
    doLog "build failed"
    exit 1
fi

cp sysinfo_collector.yml ${BASE_DIR}/bin/plugin-conf/

doLog "build success"
