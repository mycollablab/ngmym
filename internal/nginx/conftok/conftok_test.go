package conftok

import (
	"strings"
	"testing"
)

const sample = `user www-data;  # the worker user
events { worker_connections 768; }
http {
    # a } in a comment must not close the block
    log_format main '$remote_addr {not a block} "$request"';
    map $http_upgrade $connection_upgrade { default upgrade; '' close; }
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80 default_server;
        server_name "quoted name" ~^(?<sub>.+)\.example\.com$;
        location ~ \.php$ { return 200 "a;b}c"; }
        set $x "${host}_suffix";
    }
}
`

func TestParse(t *testing.T) {
	dirs, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 3 || dirs[0].Name != "user" || dirs[0].Args[0] != "www-data" {
		t.Fatalf("top level: %+v", dirs)
	}
	http := Find(dirs, "http")
	if len(http) != 1 || !http[0].HasBlock {
		t.Fatal("http block not found")
	}
	// BlockClose must be the offset of the http block's own closing brace:
	// the last one in the file.
	if want := strings.LastIndex(sample, "}"); http[0].BlockClose != want {
		t.Errorf("BlockClose = %d, want %d", http[0].BlockClose, want)
	}
	inc := Find(http[0].Block, "include")
	if len(inc) != 1 || inc[0].Args[0] != "/etc/nginx/conf.d/*.conf" {
		t.Errorf("include: %+v", inc)
	}
	lf := Find(http[0].Block, "log_format")
	if len(lf) != 1 || lf[0].Args[1] != `$remote_addr {not a block} "$request"` {
		t.Errorf("quoted string with braces: %+v", lf)
	}
	var listens, returns []string
	Walk(dirs, func(d Directive, parents []string) {
		if d.Name == "listen" {
			listens = append(listens, strings.Join(parents, ">")+":"+strings.Join(d.Args, " "))
		}
		if d.Name == "return" {
			returns = append(returns, d.Args[1])
		}
	})
	if len(listens) != 1 || listens[0] != "http>server:80 default_server" {
		t.Errorf("listen: %v", listens)
	}
	if len(returns) != 1 || returns[0] != "a;b}c" {
		t.Errorf("return: %v", returns)
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{"http {", "}", "a b", `a "unterminated;`, "a { b; } }", "; a;"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func TestSplitDump(t *testing.T) {
	dump := "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n" +
		"# configuration file /etc/nginx/nginx.conf:\nuser a;\nhttp {}\n" +
		"# configuration file /etc/nginx/conf.d/x.conf:\nserver {}\n"
	files := SplitDump(dump)
	if len(files) != 2 || files[0].Path != "/etc/nginx/nginx.conf" || files[0].Body != "user a;\nhttp {}\n" ||
		files[1].Path != "/etc/nginx/conf.d/x.conf" || files[1].Body != "server {}\n" {
		t.Errorf("files: %+v", files)
	}
}
