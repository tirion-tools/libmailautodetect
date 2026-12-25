//! Strict, bounded XML subset parser for autoconfig (config-v1.1.xml) and Autodiscover (POX)
//! documents, backed by `roxmltree` with `allow_dtd: false`.
//!
//! Accepted: UTF-8 only (optional BOM), an optional `<?xml ...?>` declaration whose encoding (if
//! given) is UTF-8, comments, elements, attributes, character data, CDATA sections, the five
//! predefined entities and numeric character references. Everything else is an error, in particular
//! any `<!DOCTYPE` (no DTD, no internal or external entities, no entity expansion) and any
//! processing instruction other than the declaration. Every resource is bounded by [`Limits`].
//! No `unsafe`, no recursion (iterative tree conversion bounded by `max_depth`).

use roxmltree::{Document, Error as RoxmlError, Node as XmlNode, NodeType, ParsingOptions};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_elements: usize,
    pub max_attrs_per_element: usize,
    pub max_name_len: usize,
    pub max_attr_value_len: usize,
    pub max_text_len: usize,
    pub max_total_text: usize,
}

impl Limits {
    /// Values chosen from the ISPDB corpus (largest file 8,712 bytes, depth 5, 230 elements).
    pub const AUTOCONFIG: Limits = Limits {
        max_bytes: 64 * 1024,
        max_depth: 12,
        max_elements: 1024,
        max_attrs_per_element: 8,
        max_name_len: 64,
        max_attr_value_len: 512,
        max_text_len: 2048,
        max_total_text: 32 * 1024,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    /// Local name (after any namespace prefix).
    pub fn local(&self) -> &str {
        local(&self.name)
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| local(k) == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| {
            if let Node::Element(e) = n {
                Some(e)
            } else {
                None
            }
        })
    }
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|e| e.local() == name)
    }
    /// Concatenated direct text children, trimmed.
    pub fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let Node::Text(t) = n {
                s.push_str(t);
            }
        }
        s.trim().to_string()
    }
}

pub fn local(name: &str) -> &str {
    match name.rfind(':') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    NotUtf8,
    Encoding,
    Doctype,
    ProcessingInstruction,
    Depth,
    TooManyElements,
    TooManyAttrs,
    NameTooLong,
    AttrTooLong,
    TextTooLong,
    TotalTextTooLong,
    DuplicateAttr,
    BadName,
    BadEntity,
    BadChar,
    Mismatch,
    Unexpected(&'static str),
    Eof,
    NoRoot,
    TrailingContent,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::TooLarge => "too_large",
            Error::NotUtf8 => "not_utf8",
            Error::Encoding => "encoding",
            Error::Doctype => "doctype",
            Error::ProcessingInstruction => "processing_instruction",
            Error::Depth => "depth",
            Error::TooManyElements => "too_many_elements",
            Error::TooManyAttrs => "too_many_attrs",
            Error::NameTooLong => "name_too_long",
            Error::AttrTooLong => "attr_too_long",
            Error::TextTooLong => "text_too_long",
            Error::TotalTextTooLong => "total_text_too_long",
            Error::DuplicateAttr => "duplicate_attr",
            Error::BadName => "bad_name",
            Error::BadEntity => "bad_entity",
            Error::BadChar => "bad_char",
            Error::Mismatch => "mismatched_end_tag",
            Error::Unexpected(_) => "unexpected",
            Error::Eof => "eof",
            Error::NoRoot => "no_root",
            Error::TrailingContent => "trailing_content",
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub elements: usize,
    pub max_depth: usize,
    pub bytes: usize,
}

/// Validates that any `<?xml ...?>` declaration at the start of `s` only specifies UTF-8
/// encoding (roxmltree parses `&str` and ignores the `encoding` pseudo-attribute).
fn check_xml_decl_encoding(s: &str) -> Result<(), Error> {
    let Some(rest) = s.strip_prefix("<?xml") else {
        return Ok(());
    };
    if !matches!(rest.as_bytes().first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        return Ok(());
    }
    let Some(end) = rest.find("?>") else {
        return Err(Error::Eof);
    };
    let decl = &rest[..end];
    let mut i = 0usize;
    let b = decl.as_bytes();
    while i < b.len() {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let kstart = i;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let key = &decl[kstart..i];
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            return Ok(());
        }
        i += 1;
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let Some(&q @ (b'"' | b'\'')) = b.get(i) else {
            return Ok(());
        };
        i += 1;
        let vstart = i;
        while i < b.len() && b[i] != q {
            i += 1;
        }
        if i >= b.len() {
            return Err(Error::Eof);
        }
        let val = &decl[vstart..i];
        i += 1;
        if key == "encoding" {
            let lower = val.to_ascii_lowercase();
            if lower != "utf-8" && lower != "utf8" {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(())
}

fn byte_offset_at(s: &str, pos: roxmltree::TextPos) -> Option<usize> {
    let mut row = 1u32;
    let mut col = 1u32;
    for (idx, ch) in s.char_indices() {
        if row == pos.row && col == pos.col {
            return Some(idx);
        }
        if ch == '\n' {
            row += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    if row == pos.row && col == pos.col {
        Some(s.len())
    } else {
        None
    }
}

fn map_roxml_error(err: RoxmlError, s: &str, lim: Limits) -> Error {
    match err {
        RoxmlError::DtdDetected | RoxmlError::InvalidExternalID(_) => Error::Doctype,
        RoxmlError::UnexpectedDeclaration(_) => Error::ProcessingInstruction,
        RoxmlError::NodesLimitReached => {
            // Distinguish excessive nesting from excessive sibling count.
            if exceeds_tag_depth(s, lim.max_depth) {
                Error::Depth
            } else {
                Error::TooManyElements
            }
        }
        RoxmlError::AttributesLimitReached | RoxmlError::NamespacesLimitReached => {
            Error::TooManyAttrs
        }
        RoxmlError::DuplicatedAttribute(_, _) | RoxmlError::DuplicatedNamespace(_, _) => {
            Error::DuplicateAttr
        }
        RoxmlError::UnexpectedCloseTag(_, _, _) | RoxmlError::UnexpectedEntityCloseTag(_) => {
            Error::Mismatch
        }
        RoxmlError::UnknownEntityReference(_, _)
        | RoxmlError::MalformedEntityReference(_)
        | RoxmlError::EntityReferenceLoop(_)
        | RoxmlError::EntityResolver(_, _) => Error::BadEntity,
        RoxmlError::InvalidName(_)
        | RoxmlError::InvalidElementNamePrefix(_)
        | RoxmlError::UnknownNamespace(_, _) => Error::BadName,
        RoxmlError::NonXmlChar(_, pos) => {
            // Numeric character references like `&#0;` or `&#xD800;` raise NonXmlChar at `&`.
            if byte_offset_at(s, pos).is_some_and(|off| s.as_bytes().get(off) == Some(&b'&')) {
                Error::BadEntity
            } else {
                Error::BadChar
            }
        }
        RoxmlError::NoRootNode => Error::NoRoot,
        RoxmlError::UnclosedRootNode | RoxmlError::UnexpectedEndOfStream => Error::Eof,
        RoxmlError::InvalidAttributeValue(_) => Error::Unexpected("< in attribute"),
        RoxmlError::InvalidComment(_) => Error::Unexpected("-- in comment"),
        RoxmlError::InvalidCharacterData(_) => Error::Unexpected("]]> in text"),
        RoxmlError::UnknownToken(pos) => {
            if let Some(off) = byte_offset_at(s, pos) {
                let tail = &s[off..];
                if tail.starts_with("<!")
                    && !tail.starts_with("<!--")
                    && !tail.starts_with("<![CDATA[")
                {
                    return Error::Doctype;
                }
                if tail.starts_with("<?") {
                    return Error::ProcessingInstruction;
                }
                if tail.is_empty() || tail == "<" {
                    return Error::Eof;
                }
                if s[..off].contains('>') {
                    return Error::TrailingContent;
                }
            }
            Error::Unexpected("token")
        }
        RoxmlError::InvalidChar(_, _, _)
        | RoxmlError::InvalidChar2(_, _, _)
        | RoxmlError::InvalidString(_, _)
        | RoxmlError::InvalidXmlPrefixUri(_)
        | RoxmlError::UnexpectedXmlUri(_)
        | RoxmlError::UnexpectedXmlnsUri(_) => Error::Unexpected("syntax"),
    }
}

/// Lightweight depth probe used only when `roxmltree` aborts early with `NodesLimitReached`
/// (e.g. tens of thousands of unclosed `<a>` tags) so callers receive `Error::Depth`.
fn exceeds_tag_depth(s: &str, max_depth: usize) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if b[i..].starts_with(b"<!--") {
            if let Some(end) = s[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if b[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = s[i + 9..].find("]]>") {
                i += 9 + end + 3;
                continue;
            }
            break;
        }
        if b[i..].starts_with(b"</") {
            depth = depth.saturating_sub(1);
        } else if !b[i..].starts_with(b"<?") && !b[i..].starts_with(b"<!") {
            // Find matching '>' outside quotes to see if self-closing.
            let mut j = i + 1;
            let mut quote = 0u8;
            while j < b.len() {
                let c = b[j];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    }
                } else if c == b'"' || c == b'\'' {
                    quote = c;
                } else if c == b'>' {
                    break;
                }
                j += 1;
            }
            let self_closing = j > i + 1 && j < b.len() && b[j - 1] == b'/';
            if !self_closing {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            i = (j + 1).min(b.len());
            continue;
        }
        i += 1;
    }
    false
}

fn check_name(name: &str, lim: Limits) -> Result<(), Error> {
    if !name.bytes().all(|b| b.is_ascii()) {
        return Err(Error::Unexpected("non-ascii name"));
    }
    if name.len() > lim.max_name_len {
        return Err(Error::NameTooLong);
    }
    Ok(())
}

fn resolve_prefix<'a>(node: XmlNode<'a, '_>, uri: &str) -> Option<&'a str> {
    if uri == roxmltree::NS_XML_URI {
        return Some("xml");
    }
    node.namespaces()
        .find(|ns| ns.name().is_some() && ns.uri() == uri)
        .and_then(|ns| ns.name())
}

fn build_element(
    node: XmlNode<'_, '_>,
    lim: Limits,
    total_text: &mut usize,
) -> Result<Element, Error> {
    let tn = node.tag_name();
    let name = match tn.namespace() {
        None => tn.name().to_string(),
        Some(uri) => {
            let matches_default = node
                .namespaces()
                .find(|ns| ns.name().is_none())
                .is_some_and(|ns| ns.uri() == uri);
            if matches_default {
                tn.name().to_string()
            } else if let Some(prefix) = resolve_prefix(node, uri) {
                format!("{prefix}:{}", tn.name())
            } else {
                tn.name().to_string()
            }
        }
    };
    check_name(&name, lim)?;

    let parent_elem = node.parent().filter(|p| p.is_element());
    let mut attrs: Vec<(String, String)> = Vec::new();

    // Preserve namespace declarations introduced on this element so `serialize` round-trips.
    for ns in node.namespaces() {
        let same_as_parent = match parent_elem {
            Some(p) => p
                .namespaces()
                .any(|pns| pns.name() == ns.name() && pns.uri() == ns.uri()),
            None => ns.name().is_none() && ns.uri().is_empty(),
        };
        if same_as_parent {
            continue;
        }
        let k = match ns.name() {
            Some(p) => format!("xmlns:{p}"),
            None => "xmlns".to_string(),
        };
        check_name(&k, lim)?;
        let v = ns.uri();
        if v.len() > lim.max_attr_value_len {
            return Err(Error::AttrTooLong);
        }
        if attrs.len() >= lim.max_attrs_per_element {
            return Err(Error::TooManyAttrs);
        }
        *total_text += v.len();
        if *total_text > lim.max_total_text {
            return Err(Error::TotalTextTooLong);
        }
        attrs.push((k, v.to_string()));
    }

    for a in node.attributes() {
        let k = match a.namespace() {
            None => a.name().to_string(),
            Some(uri) => match resolve_prefix(node, uri) {
                Some(prefix) => format!("{prefix}:{}", a.name()),
                None => a.name().to_string(),
            },
        };
        check_name(&k, lim)?;
        let v = a.value();
        if v.len() > lim.max_attr_value_len {
            return Err(Error::AttrTooLong);
        }
        if attrs.iter().any(|(existing, _)| *existing == k) {
            return Err(Error::DuplicateAttr);
        }
        if attrs.len() >= lim.max_attrs_per_element {
            return Err(Error::TooManyAttrs);
        }
        *total_text += v.len();
        if *total_text > lim.max_total_text {
            return Err(Error::TotalTextTooLong);
        }
        attrs.push((k, v.to_string()));
    }

    Ok(Element {
        name,
        attrs,
        children: Vec::new(),
    })
}

fn push_text(e: &mut Element, t: &str, lim: Limits, total_text: &mut usize) -> Result<(), Error> {
    if t.is_empty() {
        return Ok(());
    }
    *total_text += t.len();
    if *total_text > lim.max_total_text {
        return Err(Error::TotalTextTooLong);
    }
    if let Some(Node::Text(prev)) = e.children.last_mut() {
        if prev.len() + t.len() > lim.max_text_len {
            return Err(Error::TextTooLong);
        }
        prev.push_str(t);
    } else {
        if t.len() > lim.max_text_len {
            return Err(Error::TextTooLong);
        }
        e.children.push(Node::Text(t.to_string()));
    }
    Ok(())
}

pub fn parse(input: &[u8], lim: Limits) -> Result<(Element, Stats), Error> {
    if input.len() > lim.max_bytes {
        return Err(Error::TooLarge);
    }
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    let s = std::str::from_utf8(input).map_err(|_| Error::NotUtf8)?;
    check_xml_decl_encoding(s)?;

    let nodes_limit = lim
        .max_elements
        .saturating_mul(8)
        .saturating_add(1024)
        .min(u32::MAX as usize) as u32;
    let doc = Document::parse_with_options(
        s,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit,
            ..ParsingOptions::default()
        },
    )
    .map_err(|e| map_roxml_error(e, s, lim))?;

    let mut root_node: Option<XmlNode<'_, '_>> = None;
    for child in doc.root().children() {
        match child.node_type() {
            NodeType::Element => {
                if root_node.is_some() {
                    return Err(Error::TrailingContent);
                }
                root_node = Some(child);
            }
            NodeType::PI => return Err(Error::ProcessingInstruction),
            NodeType::Comment | NodeType::Text | NodeType::Root => {}
        }
    }
    let root_node = root_node.ok_or(Error::NoRoot)?;

    if lim.max_depth == 0 {
        return Err(Error::Depth);
    }
    if lim.max_elements == 0 {
        return Err(Error::TooManyElements);
    }

    let mut elements = 1usize;
    let mut total_text = 0usize;
    let mut max_depth_seen = 1usize;

    let root_elem = build_element(root_node, lim, &mut total_text)?;
    let mut stack: Vec<(Element, Option<XmlNode<'_, '_>>)> =
        vec![(root_elem, root_node.first_child())];

    loop {
        let next = stack.last_mut().unwrap().1.take();
        match next {
            Some(child) => {
                stack.last_mut().unwrap().1 = child.next_sibling();
                match child.node_type() {
                    NodeType::Element => {
                        if stack.len() >= lim.max_depth {
                            return Err(Error::Depth);
                        }
                        elements += 1;
                        if elements > lim.max_elements {
                            return Err(Error::TooManyElements);
                        }
                        let elem = build_element(child, lim, &mut total_text)?;
                        stack.push((elem, child.first_child()));
                        max_depth_seen = max_depth_seen.max(stack.len());
                    }
                    NodeType::Text => {
                        if let Some(t) = child.text() {
                            push_text(&mut stack.last_mut().unwrap().0, t, lim, &mut total_text)?;
                        }
                    }
                    NodeType::PI => return Err(Error::ProcessingInstruction),
                    NodeType::Comment | NodeType::Root => {}
                }
            }
            None => {
                let (done, _) = stack.pop().unwrap();
                match stack.last_mut() {
                    Some((parent, _)) => parent.children.push(Node::Element(done)),
                    None => {
                        return Ok((
                            done,
                            Stats {
                                elements,
                                max_depth: max_depth_seen,
                                bytes: input.len(),
                            },
                        ));
                    }
                }
            }
        }
    }
}

/// Canonical serialisation (used by the fuzz round-trip check). Iterative, like the parser.
pub fn serialize(root: &Element) -> String {
    fn esc(s: &str, attr: bool, out: &mut String) {
        for c in s.chars() {
            match c {
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '&' => out.push_str("&amp;"),
                '"' => out.push_str("&quot;"),
                '\r' => out.push_str("&#13;"),
                '\n' if attr => out.push_str("&#10;"),
                '\t' if attr => out.push_str("&#9;"),
                _ => out.push(c),
            }
        }
    }
    fn open(e: &Element, out: &mut String) {
        out.push('<');
        out.push_str(&e.name);
        for (k, v) in &e.attrs {
            out.push(' ');
            out.push_str(k);
            out.push_str("=\"");
            esc(v, true, out);
            out.push('"');
        }
        out.push('>');
    }
    let mut out = String::new();
    let mut stack: Vec<(&Element, usize)> = vec![(root, 0)];
    open(root, &mut out);
    while let Some((e, idx)) = stack.pop() {
        if idx < e.children.len() {
            stack.push((e, idx + 1));
            match &e.children[idx] {
                Node::Text(t) => esc(t, false, &mut out),
                Node::Element(ch) => {
                    open(ch, &mut out);
                    stack.push((ch, 0));
                }
            }
        } else {
            out.push_str("</");
            out.push_str(&e.name);
            out.push('>');
        }
    }
    out
}
