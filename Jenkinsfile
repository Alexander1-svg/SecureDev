// ============================================================
// Pipeline CI/CD declarativo para Jenkins  —  Proyecto SecureDev
// Auditoría de seguridad (OCY1102)
//
// Enfoque de auditoría: construir la app vulnerable, desplegarla y
// escanearla con OWASP ZAP para DEMOSTRAR que las vulnerabilidades
// existen. El reporte de ZAP queda archivado como evidencia.
//
// Etapas: Construcción -> Despliegue -> Análisis DAST (OWASP ZAP)
//
// Requisitos en el agente Jenkins:
//   - Docker disponible (Docker Desktop / Docker Engine)
//   - Plugin "HTML Publisher" (opcional, para ver el reporte ZAP)
// ============================================================
pipeline {
    agent any

    environment {
        IMAGE_NAME    = "securedev-app"
        APP_CONTAINER = "securedev-target"
        ZAP_NETWORK   = "securedev-net"
    }

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    stages {

        stage('Construcción') {
            steps {
                echo 'Construyendo la imagen Docker de la app vulnerable...'
                sh 'docker build -t ${IMAGE_NAME}:${BUILD_NUMBER} .'
            }
        }

        stage('Despliegue (objetivo del escaneo)') {
            steps {
                echo 'Levantando la aplicación en una red aislada...'
                sh '''
                    docker network create ${ZAP_NETWORK} || true
                    docker rm -f ${APP_CONTAINER} || true
                    docker run -d --name ${APP_CONTAINER} --network ${ZAP_NETWORK} \
                        ${IMAGE_NAME}:${BUILD_NUMBER}
                    sleep 8
                '''
            }
        }

        stage('Análisis DAST (OWASP ZAP)') {
            steps {
                echo 'Escaneo dinámico ACTIVO de seguridad con OWASP ZAP (full-scan)...'
                sh '''
                    mkdir -p zap-reports
                    docker run --rm --network ${ZAP_NETWORK} \
                        -v "$PWD/zap-reports":/zap/wrk:rw \
                        ghcr.io/zaproxy/zaproxy:stable \
                        zap-full-scan.py \
                            -t http://${APP_CONTAINER}:5000 \
                            -r zap-report.html \
                            -J zap-report.json \
                            -I
                '''
                // zap-full-scan.py = escaneo ACTIVO (spider + ataques).
                // -I evita que ZAP marque el build como fallido.
                // Para que las vulnerabilidades "rompan" el pipeline, quita -I
                // o usa el archivo .zap/rules.tsv con acciones FAIL.
            }
        }
    }

    post {
        always {
            echo 'Archivando el reporte de ZAP y limpiando contenedores...'
            archiveArtifacts artifacts: 'zap-reports/*', allowEmptyArchive: true
            publishHTML(target: [
                reportDir: 'zap-reports',
                reportFiles: 'zap-report.html',
                reportName: 'OWASP ZAP Report',
                keepAll: true,
                allowMissing: true,
                alwaysLinkToLastBuild: true
            ])
            sh '''
                docker rm -f ${APP_CONTAINER} || true
                docker network rm ${ZAP_NETWORK} || true
            '''
        }
        success { echo 'Pipeline completado. Revisa el reporte de ZAP.' }
        failure { echo 'El pipeline falló. Revisa los logs.' }
    }
}
