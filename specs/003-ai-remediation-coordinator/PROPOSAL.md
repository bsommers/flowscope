# Source Proposal: GA-SAST (Graph-Augmented Static Application Security Testing)

**Preserved verbatim** as the raw input this feature was distilled from. See `spec.md` in this
same directory for the taintscope-specific feature specification derived from it — including
which parts of this proposal are adopted, which are superseded by decisions taintscope has
already made, and why.

**Attribution**: pasted into the project by the user on 2026-09-03 as "a detailed,
product-agnostic structural specification" for a general graph-augmented SAST + AI-remediation
system, sourced from outside this repository.

---

## Technical Specification: Graph-Augmented Static Application Security Testing (GA-SAST) System

### 1. Architectural Overview

The system is an advanced source-code analysis pipeline consisting of three core modules:

1. The Graph Extraction Engine: Parses raw source code into a unified Abstract Syntax Tree (AST),
   Control Flow, and Data Flow schema stored within a Graph Database.
2. The Vulnerability Rules Engine: Queries the graph database to trace paths from untrusted data
   inputs (Sources) to dangerous execution targets (Sinks), matching definitions based on standard
   weakness taxonomies.
3. The AI Remediation Coordinator: Orchestrates an LLM agent by feeding it hyper-focused
   sub-graphs containing vulnerability paths to automatically generate code patches.

```text
[Raw Source Code]
       │
       ▼
 ┌───────────┐       ┌────────────────┐
 │  Parsers  │ ─────>│ Graph Database │
 └───────────┘       └───────┬────────┘
                             │
                             ▼
                     ┌────────────────┐       ┌─────────────────┐
                     │ Rules Engine   │ ─────>│ AI Context Agent│ ──> [Patched Code]
                     │ (Taint Tracer) │       └─────────────────┘
                     └────────────────┘
```

### 2. Module Specifications

#### Module A: The Graph Extraction Engine

- Input: A target directory containing source code files.
- Processing Pipeline:
  1. File Parsing: Iterate through code files and generate language-specific AST structures using
     standard syntax parsers.
  2. Node Generation: Convert syntax elements into uniform graph nodes.
  3. Edge Mapping: Draw directed relationships between nodes based on execution logic.
- Graph Data Schema:
  - Nodes:
    - File (Properties: path, language)
    - Function/Method (Properties: name, return_type, signature)
    - Variable/Parameter (Properties: name, scope, type)
    - Expression/Statement (Properties: content, line_number)
  - Edges:
    - CONTAINS (File → Function, Function → Expression)
    - CALLS (Expression → Function [Tracks call graph])
    - CFG_NEXT (Expression → Expression [Tracks sequential code execution flow])
    - DATA_FLOWS_TO (Variable/Expression → Variable/Expression [Tracks state modification and
      value tracking])

#### Module B: The Vulnerability (CWE) Rules Engine

- Core Logic: Taint Analysis (Source-to-Sink tracking).
- Data Models:
  - Source Registry: A configuration dictionary defining entry points for untrusted data (e.g.,
    HTTP request parameters, environment variables, user input streams).
  - Sink Registry: A configuration dictionary defining unsafe operations grouped by weakness
    classifications (e.g., Database Query Execution, System Command Execution, HTML Rendering
    Engines).
  - Sanitizer Registry: A list of trusted validation or encoding functions that nullify the
    "taint" of an entry variable.
- Execution Algorithm:
  1. Identify all active nodes matching definitions in the Source Registry.
  2. Identify all active nodes matching definitions in the Sink Registry.
  3. Execute a Shortest Path Graph Traversal Algorithm from each identified Source node to each
     Sink node along DATA_FLOWS_TO and CALLS edges.
  4. Condition: If a path is found and it does not cross a node designated in the Sanitizer
     Registry, flag a vulnerability instance.

#### Module C: The AI Remediation Coordinator

- Input: The specific vulnerable path output from Module B.
- Sub-Graph Isolation (Context Window Optimization):
  - Extract only the nodes and edge tracks involved in the specific source-to-sink path.
  - Pull the immediate parent and sibling nodes (the surrounding functions and imports) to
    maintain scope comprehension.
  - Do not send the entire graph or repository structure to the LLM.
- Prompt Construction Routine:
  - Assemble a programmatic prompt containing:
    1. The isolated context code snippets ordered sequentially by execution path.
    2. The specific weakness designation and description discovered.
    3. A strict directive to modify the code node where either data validation needs to occur or
       where the sink execution must be sanitized.

### 3. Workflow & Integration Lifecycle

1. Ingestion: The system initializes on a code repository, compiling the source files into memory
   structure.
2. Indexing: The Graph Extraction Engine writes the complete structure directly into a persistent
   or in-memory graph repository layer.
3. Analysis: The Rules Engine processes structural queries matching structural rules definitions
   across the graph database.
4. Reporting: Vulnerabilities are compiled into structured JSON models containing the precise
   line-by-line path of exposure.
5. Remediation Loop: The Coordinator extracts the relevant subgraph block, formats it into a
   payload vector, prompts the downstream AI coding model, parses the code block patch, and
   prompts the Graph Engine to re-evaluate the targeted node files to verify successful
   remediation.

### 4. Prompt Snippet for your AI Coding Agent

When you pass this to your AI coding agent to start the build phase, you can use this precise
instruction set:

> "Act as an expert software architect and systems engineer. Build a system matching the GA-SAST
> technical specification provided. Start by implementing Module A (The Graph Extraction Engine).
> Write a core script that scans a local directory, parses code structures into a normalized
> node-and-edge configuration, and populates an in-memory graph structure. Create a schema
> supporting AST data, call graphs, and basic data flow tracking. Provide modular interfaces so we
> can implement Module B's pathing logic next. What language and library framework do you propose
> for maximum flexibility across general syntax parsing?"
