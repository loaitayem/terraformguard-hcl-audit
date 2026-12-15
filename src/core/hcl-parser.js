'use strict';

const ID = /[\p{ID_Start}_][\p{ID_Continue}-]*/uy;
const NUMBER = /\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const HEREDOC = /<<(-?)([\p{ID_Start}_][\p{ID_Continue}-]*)[ \t]*(?:\r\n|\r|\n)/uy;
const PRECEDENCE = new Map([
  ['||', 1], ['&&', 2], ['==', 3], ['!=', 3], ['<', 4], ['<=', 4], ['>', 4], ['>=', 4],
  ['+', 5], ['-', 5], ['*', 6], ['/', 6], ['%', 6],
]);
const MAX_DEPTH = 128;

class SyntaxIssue extends Error {
  constructor(token, message) {
    super(message);
    this.line = token.line;
    this.column = token.column;
  }
}

class Lexer {
  constructor(source) {
    this.source = source;
    this.at = source.startsWith('\uFEFF') ? 1 : 0;
    this.limit = source.length;
    this.starts = [0];
    for (const match of source.matchAll(/\r\n|\r|\n/g)) this.starts.push(match.index + match[0].length);
    this.comments = [];
    this.templateDepth = 0;
    this.expressionDepth = 0;
  }

  token(kind, start, value, literals) {
    let lo = 0;
    let hi = this.starts.length;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.starts[mid] <= start) lo = mid;
      else hi = mid;
    }
    return { kind, start, end: this.at, line: lo + 1, column: start - this.starts[lo] + 1, value, literals };
  }

  match(pattern) {
    pattern.lastIndex = this.at;
    const match = pattern.exec(this.source);
    if (match && pattern.lastIndex <= this.limit) {
      this.at = pattern.lastIndex;
      return match;
    }
    return null;
  }

  next() {
    const s = this.source;
    while (this.at < this.limit) {
      const start = this.at;
      const ch = s[this.at++];
      const pair = s.slice(start, start + 2);
      if (ch === ' ' || ch === '\t') continue;
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && s[this.at] === '\n') this.at++;
        return this.token('nl', start);
      }
      if (ch === '#' || pair === '//' || pair === '/*') {
        const block = pair === '/*';
        if (block) {
          const end = s.indexOf('*/', this.at + 1);
          if (end < 0 || end + 2 > this.limit) throw new SyntaxIssue(this.token('bad', start), 'Unclosed block comment');
          this.at = end + 2;
        } else {
          while (this.at < this.limit && !/[\r\n]/.test(s[this.at])) this.at++;
        }
        const comment = this.token('comment', start, s.slice(start, this.at));
        if (!this.templateDepth) this.comments.push(comment);
        continue;
      }
      if (ch === '"') return this.quoted(start);
      if (pair === '<<') return this.heredoc(start);
      this.at = start;
      const id = this.match(ID);
      if (id) return this.token('id', start, id[0]);
      const number = this.match(NUMBER);
      if (number) return this.token('num', start, Number(number[0]));
      this.at++;
      if (s.startsWith('...', start) && start + 3 <= this.limit) {
        this.at += 2;
        return this.token('...', start);
      }
      if (['==', '!=', '<=', '>=', '&&', '||', '::', '=>'].includes(pair) && start + 2 <= this.limit) {
        this.at++;
        return this.token(pair, start);
      }
      if ('{}[]=():,?.+-*/%<>!~'.includes(ch)) return this.token(ch, start);
      throw new SyntaxIssue(this.token('bad', start), 'Unexpected character');
    }
    return this.token('eof', this.at);
  }

  templateMarker(start, scopes) {
    if (this.templateDepth >= MAX_DEPTH) throw new SyntaxIssue(this.token('bad', start), 'Template nesting limit exceeded');
    this.templateDepth++;
    try {
      const parser = new Parser(this);
      if (parser.peek().kind === '~') parser.take();
      const parts = [];
      if (this.source[start] === '$') {
        parts.push(parser.expr(true, 0, 0));
      } else {
        const directive = parser.want('id', 'Expected template directive').value;
        if (directive === 'if' || directive === 'for') {
          if (directive === 'for') parser.forIntro(true);
          parts.push(parser.expr(true, 0, 0));
          scopes.push({ directive, start, elseSeen: false });
        } else {
          const scope = scopes.at(-1);
          if (directive === 'else' && scope?.directive === 'if' && !scope.elseSeen) scope.elseSeen = true;
          else if (scope && directive === 'end' + scope.directive) scopes.pop();
          else throw new SyntaxIssue(this.token('bad', start), 'Unexpected template directive');
        }
      }
      parser.skip();
      if (parser.peek().kind === '~') { parser.take(); parser.skip(); }
      parser.want('}', 'Expected closing template brace');
      return parts;
    } finally {
      this.templateDepth--;
    }
  }

  template(start, quoted) {
    const s = this.source;
    const scopes = [];
    const literals = [];
    const children = [];
    let fragment = '';
    let segment = this.at;
    let closed = !quoted;
    const flush = () => {
      if (fragment) literals.push(this.token('string', segment, fragment));
      fragment = '';
      segment = this.at;
    };
    while (this.at < this.limit) {
      const offset = this.at++;
      const ch = s[offset];
      if (quoted && ch === '"') { closed = true; break; }
      if (quoted && /[\r\n]/.test(ch)) break;
      if (quoted && ch === '\\') {
        const escape = s[this.at++];
        const simple = { n: '\n', r: '\r', t: '\t', '"': '"', '\\': '\\' };
        if (Object.hasOwn(simple, escape)) { fragment += simple[escape]; continue; }
        if (escape === 'u' || escape === 'U') {
          const n = escape === 'u' ? 4 : 8;
          const hex = s.slice(this.at, this.at + n);
          const cp = Number.parseInt(hex, 16);
          if (this.at + n <= this.limit && hex.length === n && /^[\da-f]+$/i.test(hex) &&
              cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
            fragment += String.fromCodePoint(cp);
            this.at += n;
            continue;
          }
        }
        throw new SyntaxIssue(this.token('bad', offset), 'Invalid quoted string escape');
      }
      if ((ch === '$' || ch === '%') && s[this.at] === ch && s[this.at + 1] === '{' && this.at + 1 < this.limit) {
        fragment += ch + '{';
        this.at += 2;
      } else if ((ch === '$' || ch === '%') && s[this.at] === '{' && this.at < this.limit) {
        if (fragment) literals.push(this.token('string', segment, fragment));
        fragment = '';
        this.at++;
        children.push(...this.templateMarker(offset, scopes));
        segment = this.at;
      } else {
        fragment += ch;
      }
    }
    if (!closed) throw new SyntaxIssue(this.token('bad', start), 'Unclosed quoted string');
    if (scopes.length) throw new SyntaxIssue(this.token('bad', scopes.at(-1).start), 'Unclosed template directive');
    flush();
    return { literals, children };
  }

  quoted(start) {
    return this.string(start, true);
  }

  string(start, quoted, indent = 0) {
    const contentStart = this.at;
    const { literals, children } = this.template(start, quoted);
    const dynamic = children.length > 0;
    let value = dynamic ? undefined : literals[0]?.value ?? '';
    if (indent && value) {
      value = value.replace(/(^|[\r\n])([ \t]+)/g, (_, newline, whitespace) => newline + whitespace.slice(indent));
    }
    const token = this.token(dynamic ? 'template' : 'string', start, value, literals);
    return { ...token, children, contentStart };
  }

  heredoc(start) {
    this.at = start;
    const head = this.match(HEREDOC);
    if (!head) throw new SyntaxIssue(this.token('bad', start), 'Malformed heredoc opener');
    const [, indentAllowed, delimiter] = head;
    const limit = this.limit;
    let lineStart = this.at;
    while (lineStart <= limit) {
      let end = lineStart;
      while (end < limit && !/[\r\n]/.test(this.source[end])) end++;
      const line = this.source.slice(lineStart, end);
      const marker = indentAllowed ? line.trim() : line;
      if (marker === delimiter) {
        this.limit = lineStart;
        try {
          const indent = indentAllowed ? /^[ \t]*/.exec(line)[0].length : 0;
          const token = this.string(start, false, indent);
          this.at = end;
          return { ...token, end, heredoc: true };
        } finally { this.limit = limit; }
      }
      if (end === limit) break;
      lineStart = end + (this.source.slice(end, end + 2) === '\r\n' ? 2 : 1);
    }
    throw new SyntaxIssue(this.token('bad', start), 'Unclosed heredoc');
  }
}

class Parser {
  constructor(lexer) { this.lexer = lexer; this.look = null; }
  peek() { return this.look ??= this.lexer.next(); }
  take() { const token = this.peek(); this.look = null; return token; }
  skip() { while (this.peek().kind === 'nl') this.take(); }
  eat(kind) { return this.peek().kind === kind ? this.take() : null; }
  want(kind, message = 'Expected ' + kind) {
    const token = this.peek();
    if (token.kind !== kind) throw new SyntaxIssue(token, message);
    return this.take();
  }

  body(open, depth = 0) {
    if (depth >= MAX_DEPTH) throw new SyntaxIssue(open, 'Block nesting limit exceeded');
    const items = [];
    const names = new Set();
    const inline = open && this.peek().kind !== 'nl';
    this.skip();
    for (;;) {
      const next = this.peek();
      if (next.kind === '}' && open) return { items, close: this.take() };
      if (next.kind === 'eof') {
        if (open) throw new SyntaxIssue(open, 'Unclosed block');
        return { items, close: next };
      }
      const name = this.want('id', 'Expected an attribute or block');
      if (inline && items.length) throw new SyntaxIssue(name, 'Expected closing brace after inline attribute');
      if (this.eat('=')) {
        if (names.has(name.value)) throw new SyntaxIssue(name, 'Duplicate attribute');
        names.add(name.value);
        items.push({ ...name, kind: 'attribute', name: name.value, expr: this.expr(false, 0, 0) });
        if (inline) this.wantInlineClose();
      } else {
        if (inline) throw new SyntaxIssue(name, 'Nested blocks must begin on a new line');
        const labels = [];
        while (this.peek().kind === 'id' || this.peek().kind === 'string' && !this.peek().heredoc) labels.push(this.take());
        const start = this.want('{', 'Expected block opening brace or attribute assignment');
        const body = this.body(start, depth + 1);
        items.push({ ...name, kind: 'block', type: name.value, labels, open: start, ...body });
      }
      const after = this.peek();
      if (after.kind === 'nl') this.skip();
      else if (after.kind === 'eof' || after.kind === '}' && inline) continue;
      else throw new SyntaxIssue(after, 'Expected newline after block or attribute');
    }
  }

  wantInlineClose() {
    const token = this.peek();
    if (token.kind !== '}' && token.kind !== 'eof') throw new SyntaxIssue(token, 'Expected closing brace after inline attribute');
  }

  expr(multiline, rank, depth) {
    if (this.lexer.expressionDepth >= MAX_DEPTH) {
      throw new SyntaxIssue(this.lexer.token('bad', this.lexer.at), 'Expression nesting limit exceeded');
    }
    this.lexer.expressionDepth++;
    try { return this.expression(multiline, rank, depth); }
    finally { this.lexer.expressionDepth--; }
  }

  expression(multiline, rank, depth) {
    if (depth >= MAX_DEPTH) throw new SyntaxIssue(this.peek(), 'Expression nesting limit exceeded');
    if (multiline) this.skip();
    let left = this.term(multiline, depth);
    if (multiline) this.skip();
    for (;;) {
      const op = this.peek();
      const priority = PRECEDENCE.get(op.kind);
      if (priority === undefined || priority < rank) break;
      this.take();
      left = { ...left, kind: 'dynamic', children: [left, this.expr(multiline, priority + 1, depth + 1)] };
      if (multiline) this.skip();
    }
    if (!rank && this.eat('?')) {
      const yes = this.expr(multiline, 0, depth + 1);
      this.want(':', 'Expected colon in conditional');
      const no = this.expr(multiline, 0, depth + 1);
      return { ...left, kind: 'dynamic', children: [left, yes, no] };
    }
    return left;
  }

  term(multiline, depth) {
    const unary = [];
    while (this.peek().kind === '!' || this.peek().kind === '-') {
      unary.push(this.take());
      if (multiline) this.skip();
    }
    const first = this.take();
    let node = first;
    if (first.kind === '(') {
      node = { ...this.expr(true, 0, depth + 1), parenthesized: true };
      this.want(')', 'Unclosed parenthesized expression');
    } else if (first.kind === '[' || first.kind === '{') {
      node = this.collection(first, depth);
    } else if (first.kind === 'id') {
      if (first.value === 'true' || first.value === 'false') node = { ...first, kind: 'bool', value: first.value === 'true' };
      else if (first.value === 'null') node = { ...first, kind: 'null', value: null };
      else {
        let name = first.value;
        while (this.eat('::')) name += '::' + this.want('id').value;
        if (multiline) this.skip();
        if (this.eat('(')) node = { ...first, kind: 'call', name, children: this.arguments(depth) };
        else if (name !== first.value) throw new SyntaxIssue(first, 'Expected namespaced function arguments');
        else node = { ...first, kind: 'ref', path: [name] };
      }
    } else if (!['string', 'template', 'num'].includes(first.kind)) {
      throw new SyntaxIssue(first, 'Expected expression');
    }
    const traversal = [];
    const indices = [];
    for (;;) {
      if (multiline) this.skip();
      if (this.eat('.')) {
        const step = this.take();
        if (!['id', 'num', '*'].includes(step.kind)) throw new SyntaxIssue(step, 'Expected traversal step');
        traversal.push(step.kind === '*' ? '*' : step.value);
      } else if (this.eat('[')) {
        if (this.eat('*')) traversal.push('*');
        else {
          const index = this.expr(true, 0, depth + 1);
          traversal.push(index.kind === 'string' || index.kind === 'num' ? index.value : null);
          indices.push(index);
        }
        this.want(']', 'Unclosed index');
      } else break;
    }
    if (traversal.length) {
      node = node.kind === 'ref' ? { ...node, path: node.path.concat(traversal), children: indices } :
        { ...first, kind: 'dynamic', children: [node, ...indices] };
    }
    for (const op of unary.reverse()) {
      node = op.kind === '-' && node.kind === 'num' ? { ...op, kind: 'num', value: -node.value } :
        { ...op, kind: 'dynamic', children: [node] };
    }
    return node;
  }

  arguments(depth) {
    const children = [];
    this.skip();
    while (!this.eat(')')) {
      children.push(this.expr(true, 0, depth + 1));
      if (this.eat('...')) { this.skip(); this.want(')'); break; }
      if (!this.eat(',')) { this.want(')', 'Expected comma or closing call'); break; }
      this.skip();
    }
    return children;
  }

  forIntro(multiline) {
    if (multiline) this.skip();
    this.want('id', 'Expected iteration variable');
    if (multiline) this.skip();
    if (this.eat(',')) {
      if (multiline) this.skip();
      this.want('id', 'Expected iteration value variable');
      if (multiline) this.skip();
    }
    const keyword = this.want('id', 'Expected in keyword');
    if (keyword.value !== 'in') throw new SyntaxIssue(keyword, 'Expected in keyword');
  }

  collection(open, depth) {
    const object = open.kind === '{';
    const close = object ? '}' : ']';
    this.skip();
    if (this.peek().kind === 'id' && this.peek().value === 'for') {
      const keyword = this.take();
      const comments = this.lexer.comments.length;
      this.skip();
      if (this.peek().kind === 'id') {
        this.forIntro(true);
        const children = [this.expr(true, 0, depth + 1)];
        this.want(':');
        children.push(this.expr(true, 0, depth + 1));
        if (object) {
          this.want('=>');
          children.push(this.expr(true, 0, depth + 1));
          if (this.eat('...')) this.skip();
        }
        if (this.peek().kind === 'id' && this.peek().value === 'if') {
          this.take();
          children.push(this.expr(true, 0, depth + 1));
        }
        this.want(close, 'Unclosed for expression');
        return { ...open, kind: 'dynamic', children };
      }
      this.look = keyword;
      this.lexer.at = keyword.end;
      this.lexer.comments.length = comments;
    }
    const children = [];
    const entries = [];
    while (!this.eat(close)) {
      if (this.peek().kind === 'eof') throw new SyntaxIssue(open, 'Unclosed collection');
      if (object) {
        const key = this.expr(false, 0, depth + 1);
        if (!this.eat('=') && !this.eat(':')) throw new SyntaxIssue(this.peek(), 'Expected object key separator');
        this.skip();
        const value = this.expr(false, 0, depth + 1);
        const name = key.kind === 'ref' && key.path.length === 1 && !key.parenthesized ? key.path[0] :
          key.kind === 'string' ? key.value : undefined;
        entries.push({ key, name, value });
        if (this.eat(',')) this.skip();
        else if (this.peek().kind === 'nl') this.skip();
        else if (this.peek().kind !== close) throw new SyntaxIssue(this.peek(), 'Expected comma, newline or object closing brace');
      } else {
        children.push(this.expr(true, 0, depth + 1));
        if (this.eat(',')) this.skip();
        else if (this.peek().kind !== close) throw new SyntaxIssue(this.peek(), 'Expected comma or list closing bracket');
      }
    }
    return { ...open, kind: object ? 'object' : 'list', children, entries };
  }
}

function parseHcl(source) {
  const lexer = new Lexer(typeof source === 'string' ? source : '');
  try {
    if (typeof source !== 'string') throw new SyntaxIssue(lexer.token('bad', 0), 'Expected Terraform text');
    const { items } = new Parser(lexer).body(null);
    return { items, comments: lexer.comments, errors: [] };
  } catch (error) {
    if (error instanceof RangeError) {
      return { items: [], comments: lexer.comments, errors: [{ line: 1, column: 1, message: 'HCL complexity limit exceeded' }] };
    }
    if (!(error instanceof SyntaxIssue)) throw error;
    return { items: [], comments: lexer.comments, errors: [{ line: error.line, column: error.column, message: error.message }] };
  }
}

module.exports = { parseHcl };
