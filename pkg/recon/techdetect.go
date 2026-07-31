package recon

import (
	"regexp"
	"strings"

	"github.com/Farhaan-jpg/autobb/pkg/model"
)

// TechDetector detects technologies from HTTP responses.
type TechDetector struct {
	patterns []techPattern
}

type techPattern struct {
	Name     string
	Category string
	regex    *regexp.Regexp
	versionR *regexp.Regexp
}

// NewTechDetector creates a new technology detector.
func NewTechDetector() *TechDetector {
	return &TechDetector{
		patterns: compilePatterns(),
	}
}

// Detect identifies technologies in an endpoint's response.
func (t *TechDetector) Detect(endpoint *model.Endpoint) []model.Technology {
	var techs []model.Technology
	seen := make(map[string]bool)

	headersStr := ""
	for k, v := range endpoint.ResponseHeaders {
		headersStr += k + ": " + v + "\n"
	}

	for _, pattern := range t.patterns {
		if seen[pattern.Name] {
			continue
		}

		// Check headers
		match := pattern.regex.FindStringSubmatch(headersStr)
		// Check title
		if match == nil && endpoint.Title != "" {
			match = pattern.regex.FindStringSubmatch(endpoint.Title)
		}

		if match != nil {
			version := ""
			if pattern.versionR != nil && len(match) > 1 {
				version = match[1]
			}

			techs = append(techs, model.Technology{
				Name:      pattern.Name,
				Version:   version,
				Certainty: 90,
			})
			seen[pattern.Name] = true
		}
	}

	return techs
}

// DetectFromHeaders detects technologies from HTTP headers only.
func DetectFromHeaders(headers map[string]string) []model.Technology {
	var techs []model.Technology

	for k, v := range headers {
		lowerK := strings.ToLower(k)
		lowerV := strings.ToLower(v)

		switch {
		case lowerK == "server":
			techs = append(techs, model.Technology{
				Name:      "Server: " + v,
				Certainty: 100,
			})
		case lowerK == "x-powered-by":
			techs = append(techs, model.Technology{
				Name:      v,
				Certainty: 90,
			})
		case lowerK == "x-aspnet-version":
			techs = append(techs, model.Technology{
				Name:      "ASP.NET",
				Version:   v,
				Certainty: 95,
			})
		case lowerK == "set-cookie":
			if strings.Contains(lowerV, "php") {
				techs = append(techs, model.Technology{Name: "PHP", Certainty: 85})
			}
			if strings.Contains(lowerV, "rails") {
				techs = append(techs, model.Technology{Name: "Ruby on Rails", Certainty: 85})
			}
			if strings.Contains(lowerV, "django") {
				techs = append(techs, model.Technology{Name: "Django", Certainty: 85})
			}
			if strings.Contains(lowerV, "laravel") {
				techs = append(techs, model.Technology{Name: "Laravel", Certainty: 85})
			}
		case lowerK == "x-generator":
			techs = append(techs, model.Technology{
				Name:      v,
				Certainty: 80,
			})
		}
	}

	return techs
}

// compilePatterns builds the regex patterns for technology detection.
func compilePatterns() []techPattern {
	return []techPattern{
		{Name: "nginx", Category: "Web Server", regex: regexp.MustCompile(`(?i)nginx(?:/([\d.]+))?`)},
		{Name: "Apache", Category: "Web Server", regex: regexp.MustCompile(`(?i)Apache(?:/([\d.]+))?`)},
		{Name: "IIS", Category: "Web Server", regex: regexp.MustCompile(`(?i)IIS(?:/([\d.]+))?`)},
		{Name: "Cloudflare", Category: "CDN", regex: regexp.MustCompile(`(?i)cloudflare`)},
		{Name: "Akamai", Category: "CDN", regex: regexp.MustCompile(`(?i)akamai`)},
		{Name: "Fastly", Category: "CDN", regex: regexp.MustCompile(`(?i)fastly`)},
		{Name: "WordPress", Category: "CMS", regex: regexp.MustCompile(`(?i)wordpress|wp-content|wp-includes`)},
		{Name: "Drupal", Category: "CMS", regex: regexp.MustCompile(`(?i)drupal|sites/all|sites/default`)},
		{Name: "Joomla", Category: "CMS", regex: regexp.MustCompile(`(?i)joomla|com_content|com_modules`)},
		{Name: "PHP", Category: "Language", regex: regexp.MustCompile(`(?i)PHP(?:/([\d.]+))?`)},
		{Name: "ASP.NET", Category: "Framework", regex: regexp.MustCompile(`(?i)ASP\.NET`)},
		{Name: "Node.js", Category: "Platform", regex: regexp.MustCompile(`(?i)Node\.?js`)},
		{Name: "Express", Category: "Framework", regex: regexp.MustCompile(`(?i)express`)},
		{Name: "React", Category: "Framework", regex: regexp.MustCompile(`(?i)react|react\.js`)},
		{Name: "Angular", Category: "Framework", regex: regexp.MustCompile(`(?i)angular`)},
		{Name: "Vue.js", Category: "Framework", regex: regexp.MustCompile(`(?i)vue\.?js|vuejs`)},
		{Name: "Next.js", Category: "Framework", regex: regexp.MustCompile(`(?i)next\.?js|nextjs`)},
		{Name: "Nuxt.js", Category: "Framework", regex: regexp.MustCompile(`(?i)nuxt\.?js|nuxtjs`)},
		{Name: "Laravel", Category: "Framework", regex: regexp.MustCompile(`(?i)laravel`)},
		{Name: "Symfony", Category: "Framework", regex: regexp.MustCompile(`(?i)symfony`)},
		{Name: "Django", Category: "Framework", regex: regexp.MustCompile(`(?i)django`)},
		{Name: "Ruby on Rails", Category: "Framework", regex: regexp.MustCompile(`(?i)rails|ruby\s*on\s*rails`)},
		{Name: "Spring Boot", Category: "Framework", regex: regexp.MustCompile(`(?i)spring`)},
		{Name: "jQuery", Category: "Library", regex: regexp.MustCompile(`(?i)jquery`)},
		{Name: "Bootstrap", Category: "Library", regex: regexp.MustCompile(`(?i)bootstrap`)},
		{Name: "Tailwind CSS", Category: "Library", regex: regexp.MustCompile(`(?i)tailwind`)},
		{Name: "Webpack", Category: "Tool", regex: regexp.MustCompile(`(?i)webpack`)},
		{Name: "Google Analytics", Category: "Analytics", regex: regexp.MustCompile(`(?i)google-analytics|gtag`)},
		{Name: "Matomo", Category: "Analytics", regex: regexp.MustCompile(`(?i)matomo|piwik`)},
		{Name: "Hotjar", Category: "Analytics", regex: regexp.MustCompile(`(?i)hotjar`)},
		{Name: "reCAPTCHA", Category: "Security", regex: regexp.MustCompile(`(?i)recaptcha|g-recaptcha`)},
		{Name: "hCaptcha", Category: "Security", regex: regexp.MustCompile(`(?i)hcaptcha`)},
		{Name: "Stripe", Category: "Payment", regex: regexp.MustCompile(`(?i)stripe\.`)},
		{Name: "PayPal", Category: "Payment", regex: regexp.MustCompile(`(?i)paypal`)},
		{Name: "New Relic", Category: "Monitoring", regex: regexp.MustCompile(`(?i)newrelic|new relic`)},
		{Name: "Sentry", Category: "Error Tracking", regex: regexp.MustCompile(`(?i)sentry\.io|raven-js`)},
		{Name: "Cloudinary", Category: "Media", regex: regexp.MustCompile(`(?i)cloudinary`)},
		{Name: "Algolia", Category: "Search", regex: regexp.MustCompile(`(?i)algolia`)},
		{Name: "Elasticsearch", Category: "Search", regex: regexp.MustCompile(`(?i)elasticsearch`)},
		{Name: "GraphQL", Category: "API", regex: regexp.MustCompile(`(?i)graphql`)},
		{Name: "Swagger", Category: "API", regex: regexp.MustCompile(`(?i)swagger|openapi`)},
		{Name: "Varnish", Category: "Cache", regex: regexp.MustCompile(`(?i)varnish`)},
		{Name: "Memcached", Category: "Cache", regex: regexp.MustCompile(`(?i)memcached`)},
		{Name: "Redis", Category: "Cache", regex: regexp.MustCompile(`(?i)redis`)},
	}
}

