package main

import "strings"

// appNameRule define una regla de detección de aplicación.
// Se aplican en orden; gana la primera que coincide.
type appNameRule struct {
	// processName limita la regla a un binario específico (ej: "java").
	// Si está vacío, aplica a cualquier proceso.
	processName string
	// contains busca substring en cmdline completo (case-insensitive).
	contains string
	// appName es el nombre legible que se envía al backend.
	appName string
}

// appNameRules es la lista maestra de heurísticas compiladas.
// Para añadir soporte a una nueva aplicación, añade una entrada aquí.
// Se actualiza con cada release del agente vía autoupdate.
var appNameRules = []appNameRule{
	// Java
	{processName: "java", contains: "org.elasticsearch", appName: "elasticsearch"},
	{processName: "java", contains: "org.apache.kafka", appName: "kafka"},
	{processName: "java", contains: "jenkins", appName: "jenkins"},
	{processName: "java", contains: "org.apache.catalina", appName: "tomcat"},
	{processName: "java", contains: "com.atlassian", appName: "jira"},
	{processName: "java", contains: "org.sonarqube", appName: "sonarqube"},
	{processName: "java", contains: "org.keycloak", appName: "keycloak"},
	{processName: "java", contains: "org.springframework", appName: "spring-boot"},
	{processName: "java", contains: "org.apache.flink", appName: "flink"},
	{processName: "java", contains: "org.apache.spark", appName: "spark"},
	{processName: "java", contains: "org.gradle", appName: "gradle"},
	{processName: "java", contains: "com.intellij", appName: "intellij"},
	// Python
	{processName: "python", contains: "gunicorn", appName: "gunicorn"},
	{processName: "python", contains: "celery", appName: "celery"},
	{processName: "python", contains: "manage.py", appName: "django"},
	{processName: "python", contains: "uvicorn", appName: "uvicorn"},
	{processName: "python", contains: "airflow", appName: "airflow"},
	{processName: "python", contains: "jupyter", appName: "jupyter"},
	{processName: "python", contains: "pytest", appName: "pytest"},
	// Node
	{processName: "node", contains: "next", appName: "nextjs"},
	{processName: "node", contains: "nuxt", appName: "nuxtjs"},
	{processName: "node", contains: "nest", appName: "nestjs"},
	{processName: "node", contains: "pm2", appName: "pm2"},
	{processName: "node", contains: "webpack", appName: "webpack"},
	// Ruby
	{processName: "ruby", contains: "rails", appName: "rails"},
	{processName: "ruby", contains: "sidekiq", appName: "sidekiq"},
	{processName: "ruby", contains: "puma", appName: "puma"},
	// .NET
	{processName: "dotnet", contains: "aspnetcore", appName: "aspnetcore"},
}

// matchAppName aplica rules en orden; devuelve "" si ninguna coincide.
func matchAppName(processName, cmdline string, rules []appNameRule) string {
	nameLower := strings.ToLower(processName)
	cmdlineLower := strings.ToLower(cmdline)
	for _, rule := range rules {
		if rule.processName != "" && rule.processName != nameLower {
			continue
		}
		if rule.contains != "" && !strings.Contains(cmdlineLower, rule.contains) {
			continue
		}
		return rule.appName
	}
	return ""
}

// resolveAppName detecta el nombre de aplicación a partir del nombre
// del proceso y su cmdline completo. Aplica las heurísticas en orden.
// Devuelve "" si no se detecta ninguna aplicación conocida.
// El cmdline NUNCA se serializa; solo se usa localmente para la detección.
func resolveAppName(processName, cmdline string) string {
	return matchAppName(processName, cmdline, appNameRules)
}
