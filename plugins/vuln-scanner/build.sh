#! /bin/bash

BASE_DIR=$(dirname $(dirname $(dirname $(dirname $(readlink -f "$0")))))
SCRIPT_DIR=$(dirname $(readlink -f "$0"))

function doLog() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

BIN_NAME="vuln_scanner"

doLog "start build vuln-scanner"
cd ${SCRIPT_DIR}

if [ ! -d ${BASE_DIR}/bin/plugin-conf/ ]; then
    mkdir -p ${BASE_DIR}/bin/plugin-conf/
fi

# 注意：不清空插件目录——trivy 二进制（scripts/fetch-trivy.sh 落位）与
# 漏洞库缓存在同目录，重建只覆盖 vuln_scanner 本体。
mkdir -p ${BASE_DIR}/bin/plugins/${BIN_NAME}

GOWORK=off go mod tidy
GOWORK=off go build -ldflags="-s -w" -o ${BASE_DIR}/bin/plugins/${BIN_NAME}/${BIN_NAME} .
if [ $? -ne 0 ]; then
    doLog "build failed"
    exit 1
fi
cp vuln_scanner.conf.yml ${BASE_DIR}/bin/plugins/${BIN_NAME}/
cp vuln_scanner.yml ${BASE_DIR}/bin/plugin-conf/

doLog "build success"
