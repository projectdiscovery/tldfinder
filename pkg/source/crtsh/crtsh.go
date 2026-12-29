package crtsh

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	// postgres driver
	jsoniter "github.com/json-iterator/go"
	_ "github.com/lib/pq"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/tldfinder/pkg/session"
	"github.com/projectdiscovery/tldfinder/pkg/source"
	contextutil "github.com/projectdiscovery/utils/context"
)

func newExtractor(query string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)[a-zA-Z0-9\*_.-]+\.` + regexp.QuoteMeta(query))
}

type Source struct {
	timeTaken time.Duration
	errors    int
	results   int
}

func (s *Source) Run(ctx context.Context, query string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	s.errors = 0
	s.results = 0

	go func() {
		defer func(startTime time.Time) {
			s.timeTaken = time.Since(startTime)
			close(results)
		}(time.Now())

		extractor := newExtractor(query)
		// The SQL endpoint is a direct TCP connection to crt.sh:5432 that no proxy
		// can carry. When the user asked for a proxy, the route out is theirs, so
		// this source uses its HTTPS endpoint - which goes through the session's
		// transport - instead of dialling around it.
		if usesSQLEndpoint(sess) {
			count, sqlErr := s.getSubdomainsFromSQL(ctx, query, extractor, results)
			if count > 0 {
				return
			}
			// A failed SQL attempt does not end the query: the HTTPS endpoint may
			// still answer it. The failure is held back until the fallback's
			// outcome is known, because a query the fallback answered - even with
			// an empty answer - is not a source failure, and reporting it as one
			// failed a valid empty result.
			httpOK := s.getSubdomainsFromHTTP(ctx, query, extractor, sess, results)
			if !httpOK && sqlErr != nil {
				results <- source.Result{Source: s.Name(), Type: source.Error, Error: sqlErr}
				s.errors++
			}
			return
		}
		gologger.Debug().Label(s.Name()).Msg("using the HTTPS endpoint because a proxy is configured")
		_ = s.getSubdomainsFromHTTP(ctx, query, extractor, sess, results)

	}()

	return results
}

// usesSQLEndpoint reports whether the direct SQL connection may be used. A proxy
// the user asked for rules it out: no proxy carries that connection, so the source
// uses the HTTPS endpoint that does go through it.
func usesSQLEndpoint(sess *session.Session) bool {
	return !sess.HasProxy()
}

// openDatabase is a seam for tests: the SQL endpoint is a direct connection that
// no test should open.
var openDatabase = func(dsn string) (*sql.DB, error) {
	return sql.Open("postgres", dsn)
}

// defaultConnectTimeout bounds the TCP connect to the SQL endpoint. Without it a
// filtered port stalls the run until the enumeration deadline, because the
// driver waits on a dial that nothing answers.
const defaultConnectTimeout = 10

// postgresDSN is the crt.sh SQL endpoint, with a connect timeout so an
// unreachable host fails instead of hanging.
func postgresDSN(connectTimeoutSeconds int) string {
	if connectTimeoutSeconds <= 0 {
		connectTimeoutSeconds = defaultConnectTimeout
	}
	return fmt.Sprintf("host=crt.sh user=guest dbname=certwatch sslmode=disable binary_parameters=yes connect_timeout=%d", connectTimeoutSeconds)
}

// getSubdomainsFromSQL returns the rows it read and the failure that stopped it.
// The error is returned rather than reported: the caller decides whether it was
// recovered by the HTTPS fallback.
func (s *Source) getSubdomainsFromSQL(ctx context.Context, query string, extractor *regexp.Regexp, results chan source.Result) (int, error) {
	db, err := openDatabase(postgresDSN(defaultConnectTimeout))
	if err != nil {
		return 0, err
	}

	defer func() { _ = db.Close() }()

	limitClause := ""
	if all, ok := ctx.Value(contextutil.ContextArg("All")).(contextutil.ContextArg); ok {
		if allBool, err := strconv.ParseBool(string(all)); err == nil && !allBool {
			limitClause = "LIMIT 10000"
		}
	}

	sqlQuery := fmt.Sprintf(`WITH ci AS (
				SELECT min(sub.CERTIFICATE_ID) ID,
					min(sub.ISSUER_CA_ID) ISSUER_CA_ID,
					array_agg(DISTINCT sub.NAME_VALUE) NAME_VALUES,
					x509_commonName(sub.CERTIFICATE) COMMON_NAME,
					x509_notBefore(sub.CERTIFICATE) NOT_BEFORE,
					x509_notAfter(sub.CERTIFICATE) NOT_AFTER,
					encode(x509_serialNumber(sub.CERTIFICATE), 'hex') SERIAL_NUMBER
					FROM (SELECT *
							FROM certificate_and_identities cai
							WHERE plainto_tsquery('certwatch', $1) @@ identities(cai.CERTIFICATE)
								AND cai.NAME_VALUE ILIKE ('%%' || $1 || '%%')
								%s
						) sub
					GROUP BY sub.CERTIFICATE
			)
			SELECT array_to_string(ci.NAME_VALUES, chr(10)) NAME_VALUE
				FROM ci
						LEFT JOIN LATERAL (
							SELECT min(ctle.ENTRY_TIMESTAMP) ENTRY_TIMESTAMP
								FROM ct_log_entry ctle
								WHERE ctle.CERTIFICATE_ID = ci.ID
						) le ON TRUE,
					ca
				WHERE ci.ISSUER_CA_ID = ca.ID
				ORDER BY le.ENTRY_TIMESTAMP DESC NULLS LAST;`, limitClause)
	rows, err := db.QueryContext(ctx, sqlQuery, query)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()

	var count int
	var data string
	// Parse all the rows getting subdomains
	for rows.Next() {

		err := rows.Scan(&data)
		if err != nil {
			return count, err
		}

		count++
		for _, domains := range strings.Split(data, "\n") {
			for _, value := range extractor.FindAllString(domains, -1) {
				if value != "" {
					results <- source.Result{Source: s.Name(), Type: source.Domain, Value: strings.ToLower(value)}
					s.results++
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return count, err
	}
	return count, nil
}

type domainEntry struct {
	ID        int    `json:"id"`
	NameValue string `json:"name_value"`
}

func (s *Source) getSubdomainsFromHTTP(ctx context.Context, query string, extractor *regexp.Regexp, sess *session.Session, results chan source.Result) bool {
	resp, err := sess.SimpleGet(ctx, fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", query))
	if err != nil {
		results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		s.errors++
		sess.DiscardHTTPResponse(resp)
		return false
	}

	var domains []domainEntry
	err = jsoniter.NewDecoder(resp.Body).Decode(&domains)
	if err != nil {
		results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		s.errors++
		_ = resp.Body.Close()
		return false
	}

	_ = resp.Body.Close()

	for _, domain := range domains {
		for _, value := range strings.Split(domain.NameValue, "\n") {
			for _, value := range extractor.FindAllString(value, -1) {
				if value != "" {
					results <- source.Result{Source: s.Name(), Type: source.Domain, Value: strings.ToLower(value)}
					s.results++
				}
			}
		}
	}

	return true
}

func (s *Source) Name() string {
	return "crtsh"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) SupportedDiscoveryModes() []source.DiscoveryMode {
	return []source.DiscoveryMode{source.DNSMode}
}

func (s *Source) DiscoveryType() source.DiscoveryType {
	return source.Passive
}

func (s *Source) NeedsKey() bool {
	return false
}

func (s *Source) AddApiKeys(_ []string) {
	// no key needed
}

func (s *Source) Statistics() source.Statistics {
	return source.Statistics{
		Errors:    s.errors,
		Results:   s.results,
		TimeTaken: s.timeTaken,
	}
}
