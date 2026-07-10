package main

import "testing"

func TestResolveAppName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		process string
		cmdline string
		want    string
	}{
		{"java", "/usr/bin/java -cp org.elasticsearch.server", "elasticsearch"},
		{"java", "-Dkafka.logs.dir=/var/log org.apache.kafka", "kafka"},
		{"java", "/usr/bin/java -jar app.jar", ""},
		{"python", "python manage.py runserver", "django"},
		{"node", "node /app/node_modules/next/dist/bin/next start", "nextjs"},
		{"nginx", "/usr/sbin/nginx", ""},
	}
	for _, tc := range cases {
		if got := resolveAppName(tc.process, tc.cmdline); got != tc.want {
			t.Errorf("resolveAppName(%q, %q) = %q, want %q", tc.process, tc.cmdline, got, tc.want)
		}
	}
}

func TestMatchAppNameEmptyProcessNameRule(t *testing.T) {
	t.Parallel()
	rules := []appNameRule{
		{processName: "", contains: "org.elasticsearch", appName: "elasticsearch"},
	}
	if got := matchAppName("ruby", "java org.elasticsearch.bootstrap", rules); got != "elasticsearch" {
		t.Fatalf("matchAppName with empty processName rule = %q, want elasticsearch", got)
	}
	if got := matchAppName("nginx", "nginx -g daemon", rules); got != "" {
		t.Fatalf("matchAppName without match = %q, want empty", got)
	}
}
