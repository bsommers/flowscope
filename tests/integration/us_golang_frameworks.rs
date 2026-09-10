//! Integration tests for Go Framework Route Synthesizers (Phase 11 / Spec 022).

use flowscope::ir::FrameworkType;
use flowscope::ir::golang::parse_golang_file;
use std::path::Path;

#[test]
fn test_net_http_route_handler_detection() {
    let go_code = r#"
package main

import "net/http"

func main() {
    http.HandleFunc("/api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("pong"))
    })
}

func NamedHandler(w http.ResponseWriter, r *http.Request) {
    w.Write([]byte("named"))
}
"#;

    let source_file = parse_golang_file(Path::new("main.go"), go_code).expect("parses");

    // Check named handler has GoNetHttp framework
    let named = source_file
        .functions
        .iter()
        .find(|f| f.name == "NamedHandler");
    assert!(named.is_some());
    assert_eq!(
        named.unwrap().route_info.as_ref().map(|r| r.framework),
        Some(FrameworkType::GoNetHttp)
    );

    // Check inline route handler was extracted
    let inline_route = source_file.functions.iter().find(|f| {
        f.route_info
            .as_ref()
            .is_some_and(|r| r.path == "/api/v1/ping" && r.framework == FrameworkType::GoNetHttp)
    });
    assert!(
        inline_route.is_some(),
        "Expected extracted inline route for /api/v1/ping"
    );
}

#[test]
fn test_gin_route_detection() {
    let go_code = r#"
package main

import (
    "github.com/gin-gonic/gin"
)

func main() {
    r := gin.Default()
    r.GET("/api/search", func(c *gin.Context) {
        query := c.Query("q")
        c.JSON(200, gin.H{"query": query})
    })
    r.POST("/api/user", HandleUser)
}

func HandleUser(c *gin.Context) {
    name := c.PostForm("name")
    c.String(200, name)
}
"#;

    let source_file = parse_golang_file(Path::new("server.go"), go_code).expect("parses");

    // Check HandleUser
    let handle_user = source_file
        .functions
        .iter()
        .find(|f| f.name == "HandleUser");
    assert!(handle_user.is_some());
    assert_eq!(
        handle_user
            .unwrap()
            .route_info
            .as_ref()
            .map(|r| r.framework),
        Some(FrameworkType::GoGin)
    );

    // Check inline GET /api/search
    let search_route = source_file.functions.iter().find(|f| {
        f.route_info
            .as_ref()
            .is_some_and(|r| r.path == "/api/search" && r.framework == FrameworkType::GoGin)
    });
    assert!(
        search_route.is_some(),
        "Expected extracted Gin route for /api/search"
    );
}

#[test]
fn test_chi_and_fiber_and_echo_detection() {
    let go_code = r#"
package main

import (
    "github.com/go-chi/chi/v5"
    "github.com/gofiber/fiber/v2"
    "github.com/labstack/echo/v4"
)

func ChiHandler(w http.ResponseWriter, r *http.Request) {}
func FiberHandler(c *fiber.Ctx) error { return nil }
func EchoHandler(c echo.Context) error { return nil }
"#;

    let source_file = parse_golang_file(Path::new("routes.go"), go_code).expect("parses");

    let chi = source_file
        .functions
        .iter()
        .find(|f| f.name == "ChiHandler")
        .unwrap();
    assert_eq!(
        chi.route_info.as_ref().map(|r| r.framework),
        Some(FrameworkType::GoNetHttp)
    );

    let fiber = source_file
        .functions
        .iter()
        .find(|f| f.name == "FiberHandler")
        .unwrap();
    assert_eq!(
        fiber.route_info.as_ref().map(|r| r.framework),
        Some(FrameworkType::GoFiber)
    );

    let echo = source_file
        .functions
        .iter()
        .find(|f| f.name == "EchoHandler")
        .unwrap();
    assert_eq!(
        echo.route_info.as_ref().map(|r| r.framework),
        Some(FrameworkType::GoEcho)
    );
}
