#![forbid(unsafe_code)]
//! the asset search language. an operator or an agent writes an expression
//! such as `domain=example.com and port>8000`, and every asset of the scope
//! that satisfies it is returned.
//!
//! the grammar, the limits and the match rules are those of the reference
//! application. that application compiles an expression to sql. acedia keeps
//! assets in the workspace, so the same expression is evaluated here against
//! each asset. nothing in an expression can name a column or a table: only a
//! known field is compared, with the operator that field allows.
//!
//! - `field=value` matches when the field contains the value, without regard
//!   to case.
//! - `field==value` matches an exact value.
//! - `field!=value` keeps the assets whose field does not contain the value,
//!   and the assets that have no value for the field.
//! - a numeric field compares with `>`, `>=`, `<` and `<=` as well.
//! - a bare word matches any text of the asset.
//!
//! `and` binds tighter than `or`. parentheses group. the kind of an asset is
//! not a field: it is a separate filter, so an expression cannot widen it.

use crate::model::{Asset, AssetKind, Id, Workspace};
use std::fmt;

/// the longest expression that is read.
pub const QUERY_LIMIT: usize = 4096;
/// the deepest nesting of parentheses that is read.
pub const DEPTH_LIMIT: usize = 32;
/// the most assets one search returns.
pub const SEARCH_LIMIT: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operator {
    Contains,
    Exact,
    NotContains,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

impl Operator {
    fn symbol(self) -> &'static str {
        match self {
            Self::Contains => "=",
            Self::Exact => "==",
            Self::NotContains => "!=",
            Self::Greater => ">",
            Self::GreaterEqual => ">=",
            Self::Less => "<",
            Self::LessEqual => "<=",
        }
    }
}

/// a field an expression may compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// any text of the asset.
    Bare,
    /// the value of a domain asset, with or without its subdomains.
    Domain,
    /// the value of a root domain asset.
    RootDomain,
    /// the value of an address asset.
    Ip,
    /// the value of an endpoint or service asset.
    Url,
    /// an attribute that holds text.
    Text(&'static str),
    /// the attribute that holds a list of technologies.
    Technologies,
    /// an attribute that holds a whole number.
    Number(&'static str),
    Company,
    Task,
}

/// one comparison of an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub field: Field,
    pub operator: Operator,
    pub value: String,
}

/// a parsed expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    Every(Vec<Query>),
    Any(Vec<Query>),
    Condition(Condition),
}

/// why an expression was refused. nothing is searched in any of these cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    TooLong,
    /// the expression ends before it is complete.
    Incomplete,
    /// a token appears where no token may, such as a second operator.
    Unexpected(String),
    MissingClosing,
    TooDeep,
    /// a field that holds a whole number was given something else.
    NotANumber {
        field: &'static str,
        value: String,
    },
    /// a field was compared with an operator it does not allow.
    UnsupportedOperator {
        field: &'static str,
        operator: Operator,
    },
    /// the company or the task was not named by an identifier.
    NotAnId {
        field: &'static str,
        value: String,
    },
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const PREFIX: &str = "asset search: ";
        match self {
            Self::TooLong => write!(f, "{PREFIX}the expression is over {QUERY_LIMIT} characters"),
            Self::Incomplete => write!(f, "{PREFIX}the expression is incomplete"),
            Self::Unexpected(token) => {
                write!(f, "{PREFIX}unexpected {token}")
            }
            Self::MissingClosing => write!(f, "{PREFIX}a closing parenthesis is missing"),
            Self::TooDeep => write!(
                f,
                "{PREFIX}parentheses are nested deeper than {DEPTH_LIMIT}"
            ),
            Self::NotANumber { field, value } => {
                write!(f, "{PREFIX}{field} needs a whole number, not {value:?}")
            }
            Self::UnsupportedOperator { field, operator } => write!(
                f,
                "{PREFIX}{field} does not support {operator}",
                operator = operator.symbol()
            ),
            Self::NotAnId { field, value } => {
                write!(f, "{PREFIX}{field} needs an identifier, not {value:?}")
            }
        }
    }
}

impl std::error::Error for QueryError {}

/// the kind an asset filter names, by its written name.
pub fn kind_named(name: &str) -> Option<AssetKind> {
    match name.trim().to_lowercase().as_str() {
        "root_domain" | "rootdomain" | "root domain" => Some(AssetKind::RootDomain),
        "subdomain" => Some(AssetKind::Subdomain),
        "ip" => Some(AssetKind::Ip),
        "service" => Some(AssetKind::Service),
        "app" => Some(AssetKind::App),
        "endpoint" => Some(AssetKind::Endpoint),
        _ => None,
    }
}

/// a text attribute and the name it is written as in an expression.
const TEXT_FIELDS: [(&str, &str); 10] = [
    ("page_title", "title"),
    ("title", "title"),
    ("icp", "icp"),
    ("service_name", "service_name"),
    ("app_name", "app_name"),
    ("app_description", "app_description"),
    ("bundle_id", "bundle_id"),
    ("category", "category"),
    ("app_icp", "app_icp"),
    ("method", "method"),
];

const TECHNOLOGY_FIELDS: [&str; 3] = ["technology", "technologies", "tech"];
const NUMBER_FIELDS: [(&str, &str); 3] = [
    ("port", "port"),
    ("status_code", "status_code"),
    ("status", "status_code"),
];

fn field_named(name: &str) -> Option<Field> {
    if let Some((_, attribute)) = TEXT_FIELDS.iter().find(|(written, _)| *written == name) {
        return Some(Field::Text(attribute));
    }
    if TECHNOLOGY_FIELDS.contains(&name) {
        return Some(Field::Technologies);
    }
    if let Some((_, attribute)) = NUMBER_FIELDS.iter().find(|(written, _)| *written == name) {
        return Some(Field::Number(attribute));
    }
    match name {
        "domain" => Some(Field::Domain),
        "root_domain" => Some(Field::RootDomain),
        "ip" => Some(Field::Ip),
        "url" => Some(Field::Url),
        "company_id" => Some(Field::Company),
        "task_id" => Some(Field::Task),
        _ => None,
    }
}

fn field_name(field: Field) -> &'static str {
    match field {
        Field::Text(name) | Field::Number(name) => name,
        Field::Technologies => "technologies",
        Field::Company => "company_id",
        Field::Task => "task_id",
        Field::Domain => "domain",
        Field::RootDomain => "root_domain",
        Field::Ip => "ip",
        Field::Url => "url",
        Field::Bare => "",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Condition(Condition),
    Word(String),
    And,
    Or,
    Left,
    Right,
    End,
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Self::And | Self::Or | Self::Left | Self::Right | Self::End => {
                format!("'{}'", self.symbol())
            }
            Self::Condition(condition) => format!(
                "'{}{}{}'",
                field_name(condition.field),
                condition.operator.symbol(),
                condition.value
            ),
            Self::Word(word) => format!("'{word}'"),
        }
    }

    fn symbol(&self) -> &'static str {
        match self {
            Self::And => "and",
            Self::Or => "or",
            Self::Left => "(",
            Self::Right => ")",
            _ => "end of expression",
        }
    }
}

fn is_identifier_start(character: char) -> bool {
    character == '_' || character.is_ascii_alphabetic()
}

fn is_identifier(character: char) -> bool {
    is_identifier_start(character) || character.is_ascii_digit()
}

/// reads a quoted or plain value. a plain value ends at whitespace or at a
/// parenthesis.
fn read_value(characters: &[char], position: usize) -> (String, usize) {
    match characters.get(position) {
        None => (String::new(), position),
        Some('"') => {
            let mut end = position + 1;
            while end < characters.len() && characters[end] != '"' {
                end += 1;
            }
            let value: String = characters[position + 1..end].iter().collect();
            // an unclosed quote ends with the text: nothing after it is read.
            if end < characters.len() {
                end += 1;
            }
            (value, end)
        }
        Some(_) => {
            let mut end = position;
            while end < characters.len()
                && !characters[end].is_whitespace()
                && !matches!(characters[end], '(' | ')')
            {
                end += 1;
            }
            (characters[position..end].iter().collect(), end)
        }
    }
}

/// reads `field operator value` at a position, when a known field starts there.
fn read_condition(characters: &[char], position: usize) -> Option<(Condition, usize)> {
    if !characters
        .get(position)
        .is_some_and(|first| is_identifier_start(*first))
    {
        return None;
    }
    let mut end = position;
    while end < characters.len() && is_identifier(characters[end]) {
        end += 1;
    }
    let name: String = characters[position..end].iter().collect();
    let name = name.to_lowercase();
    let field = field_named(&name)?;
    let operator = match (characters.get(end), characters.get(end + 1)) {
        (Some('='), Some('=')) => (Operator::Exact, 2),
        (Some('!'), Some('=')) => (Operator::NotContains, 2),
        (Some('>'), Some('=')) => (Operator::GreaterEqual, 2),
        (Some('<'), Some('=')) => (Operator::LessEqual, 2),
        (Some('>'), _) => (Operator::Greater, 1),
        (Some('<'), _) => (Operator::Less, 1),
        (Some('='), _) => (Operator::Contains, 1),
        _ => return None,
    };
    let (value, after) = read_value(characters, end + operator.1);
    if after == end + operator.1 || value.is_empty() {
        return None;
    }
    Some((
        Condition {
            field,
            operator: operator.0,
            value,
        },
        after,
    ))
}

fn tokenize(text: &str) -> Vec<Token> {
    let characters: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut position = 0;
    while position < characters.len() {
        if characters[position].is_whitespace() {
            position += 1;
            continue;
        }
        match characters[position] {
            '(' => {
                tokens.push(Token::Left);
                position += 1;
            }
            ')' => {
                tokens.push(Token::Right);
                position += 1;
            }
            _ => {
                if let Some((condition, after)) = read_condition(&characters, position) {
                    tokens.push(Token::Condition(condition));
                    position = after;
                    continue;
                }
                let (word, after) = read_value(&characters, position);
                if word.is_empty() {
                    position += 1;
                    continue;
                }
                position = after;
                tokens.push(match word.to_uppercase().as_str() {
                    "AND" => Token::And,
                    "OR" => Token::Or,
                    _ => Token::Word(word),
                });
            }
        }
    }
    tokens.push(Token::End);
    tokens
}

struct Parser {
    tokens: Vec<Token>,
    position: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.position).unwrap_or(&Token::End)
    }

    fn take(&mut self) -> Token {
        let token = self.peek().clone();
        self.position += 1;
        token
    }

    fn chain(
        &mut self,
        operator: &Token,
        atom: fn(&mut Self) -> Result<Query, QueryError>,
        join: fn(Vec<Query>) -> Query,
    ) -> Result<Query, QueryError> {
        let mut children = vec![atom(self)?];
        while self.peek() == operator {
            self.take();
            children.push(atom(self)?);
        }
        // a chain of one child is that child.
        if children.len() == 1 {
            Ok(children.pop().expect("a chain holds one child"))
        } else {
            Ok(join(children))
        }
    }

    fn any(&mut self) -> Result<Query, QueryError> {
        self.chain(&Token::Or, Self::every, Query::Any)
    }

    fn every(&mut self) -> Result<Query, QueryError> {
        self.chain(&Token::And, Self::atom, Query::Every)
    }

    fn atom(&mut self) -> Result<Query, QueryError> {
        match self.take() {
            Token::Condition(condition) => {
                check(&condition)?;
                Ok(Query::Condition(condition))
            }
            Token::Word(word) => Ok(Query::Condition(Condition {
                field: Field::Bare,
                operator: Operator::Contains,
                value: word,
            })),
            Token::Left => {
                // the parenthesis just read counts, so thirty-two nestings
                // pass and the thirty-third is refused.
                if self.depth() > DEPTH_LIMIT {
                    return Err(QueryError::TooDeep);
                }
                let query = self.any()?;
                if self.take() != Token::Right {
                    return Err(QueryError::MissingClosing);
                }
                Ok(query)
            }
            Token::End => Err(QueryError::Incomplete),
            token => Err(QueryError::Unexpected(token.describe())),
        }
    }

    /// how many parentheses are open around the parser's position.
    fn depth(&self) -> usize {
        self.tokens[..self.position.min(self.tokens.len())]
            .iter()
            .filter(|token| **token == Token::Left)
            .count()
    }
}

/// checks that a comparison can be made: a whole number for a numeric field,
/// an identifier for the company or the task, and an operator the field
/// allows. nothing is compared until every comparison passed this.
fn check(condition: &Condition) -> Result<(), QueryError> {
    let text_operators = matches!(
        condition.operator,
        Operator::Contains | Operator::Exact | Operator::NotContains
    );
    match condition.field {
        Field::Number(name) => {
            if condition.value.parse::<i64>().is_err() {
                return Err(QueryError::NotANumber {
                    field: name,
                    value: condition.value.clone(),
                });
            }
            if text_operators
                || matches!(
                    condition.operator,
                    Operator::Greater
                        | Operator::GreaterEqual
                        | Operator::Less
                        | Operator::LessEqual
                )
            {
                Ok(())
            } else {
                Err(QueryError::UnsupportedOperator {
                    field: name,
                    operator: condition.operator,
                })
            }
        }
        Field::Text(_)
        | Field::Domain
        | Field::RootDomain
        | Field::Ip
        | Field::Url
        | Field::Bare
        | Field::Technologies => {
            if text_operators {
                Ok(())
            } else {
                Err(QueryError::UnsupportedOperator {
                    field: field_name(condition.field),
                    operator: condition.operator,
                })
            }
        }
        Field::Company | Field::Task => {
            if condition.value.parse::<Id>().is_err() {
                return Err(QueryError::NotAnId {
                    field: field_name(condition.field),
                    value: condition.value.clone(),
                });
            }
            if text_operators {
                Ok(())
            } else {
                Err(QueryError::UnsupportedOperator {
                    field: field_name(condition.field),
                    operator: condition.operator,
                })
            }
        }
    }
}

/// reads an expression. blank text is no expression: every asset of the scope
/// matches it.
pub fn parse(text: &str) -> Result<Option<Query>, QueryError> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    if text.chars().count() > QUERY_LIMIT {
        return Err(QueryError::TooLong);
    }
    let mut parser = Parser {
        tokens: tokenize(text),
        position: 0,
    };
    let query = parser.any()?;
    if parser.peek() != &Token::End {
        return Err(QueryError::Unexpected(parser.peek().describe()));
    }
    Ok(Some(query))
}

/// the members of the technology attribute, which holds a list.
fn technologies(asset: &Asset) -> Vec<&str> {
    asset
        .attributes
        .get("technologies")
        .map_or_else(Vec::new, |list| list.split(',').map(str::trim).collect())
}

/// the text of a text field of an asset, when the asset has one.
fn text_of(asset: &Asset, field: Field) -> Option<&str> {
    match field {
        Field::Text(name) => asset.attributes.get(name).map(String::as_str),
        Field::Domain => matches!(asset.kind, AssetKind::Subdomain | AssetKind::RootDomain)
            .then_some(asset.value.as_str()),
        Field::RootDomain => (asset.kind == AssetKind::RootDomain).then_some(asset.value.as_str()),
        Field::Ip => (asset.kind == AssetKind::Ip).then_some(asset.value.as_str()),
        Field::Url => matches!(asset.kind, AssetKind::Endpoint | AssetKind::Service)
            .then_some(asset.value.as_str()),
        _ => None,
    }
}

fn contains(text: &str, part: &str) -> bool {
    text.to_lowercase().contains(&part.to_lowercase())
}

/// whether the assets of a task are linked to it. an asset belongs to a task
/// through an anchor: a node of the task names it.
pub fn asset_in_task(workspace: &Workspace, asset: &Asset, task: Id) -> bool {
    workspace.anchors.iter().any(|(node, asset_id)| {
        *asset_id == asset.id
            && workspace
                .nodes
                .get(node)
                .is_some_and(|node| node.task_id == task)
    })
}

impl Query {
    /// whether one asset satisfies the expression. a task is needed only for
    /// a comparison with `task_id`.
    pub fn matches(&self, workspace: &Workspace, asset: &Asset) -> bool {
        match self {
            Self::Every(children) => children.iter().all(|child| child.matches(workspace, asset)),
            Self::Any(children) => children.iter().any(|child| child.matches(workspace, asset)),
            Self::Condition(condition) => condition.matches(workspace, asset),
        }
    }
}

impl Condition {
    fn matches(&self, workspace: &Workspace, asset: &Asset) -> bool {
        let value = self.value.as_str();
        match self.field {
            // a bare word is looked for in the value and in every attribute.
            Field::Bare => {
                contains(&asset.value, value)
                    || asset.attributes.values().any(|text| contains(text, value))
            }
            Field::Text(_) | Field::Domain | Field::RootDomain | Field::Ip | Field::Url => {
                match self.operator {
                    Operator::Contains => {
                        text_of(asset, self.field).is_some_and(|t| contains(t, value))
                    }
                    Operator::Exact => text_of(asset, self.field) == Some(value),
                    // an asset without the field is kept: it does not hold the value.
                    Operator::NotContains => {
                        text_of(asset, self.field).is_none_or(|t| !contains(t, value))
                    }
                    _ => false,
                }
            }
            Field::Technologies => {
                let members = technologies(asset);
                match self.operator {
                    Operator::Contains => members.iter().any(|member| contains(member, value)),
                    Operator::Exact => members.contains(&value),
                    Operator::NotContains => !members.contains(&value),
                    _ => false,
                }
            }
            Field::Number(name) => {
                let Ok(expected) = value.parse::<i64>() else {
                    return false;
                };
                let found = asset
                    .attributes
                    .get(name)
                    .and_then(|text| text.trim().parse::<i64>().ok());
                match (self.operator, found) {
                    // an asset with no number is kept by an exclusion.
                    (Operator::NotContains, None) => true,
                    (_, None) => false,
                    (operator, Some(found)) => match operator {
                        Operator::Contains | Operator::Exact => found == expected,
                        Operator::NotContains => found != expected,
                        Operator::Greater => found > expected,
                        Operator::GreaterEqual => found >= expected,
                        Operator::Less => found < expected,
                        Operator::LessEqual => found <= expected,
                    },
                }
            }
            Field::Company => {
                let found = asset.company_id;
                match value.parse::<Id>() {
                    Ok(expected) => match self.operator {
                        Operator::NotContains => found != expected,
                        _ => found == expected,
                    },
                    Err(_) => false,
                }
            }
            // an identifier that does not parse matches nothing.
            Field::Task => value.parse::<Id>().is_ok_and(|task| {
                let inside = asset_in_task(workspace, asset, task);
                inside != (self.operator == Operator::NotContains)
            }),
        }
    }
}

/// the scope of a search. it is applied to every asset on its own, outside the
/// expression, so no expression can reach past it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Company(Id),
    /// the assets linked to the task, and the assets its scope rules name.
    Task(Id),
}

impl Scope {
    fn allows(self, workspace: &Workspace, asset: &Asset) -> bool {
        match self {
            Self::Company(company) => asset.company_id == company,
            Self::Task(task) => asset_in_task(workspace, asset, task),
        }
    }
}

/// every asset of the scope that satisfies the expression, at most
/// `SEARCH_LIMIT` of them, with the number of all that satisfy it. blank text
/// matches every asset of the scope. `kind` filters separately.
pub fn search(
    workspace: &Workspace,
    scope: Scope,
    expression: &str,
    kind: Option<AssetKind>,
) -> Result<(Vec<Asset>, usize), QueryError> {
    let query = parse(expression)?;
    let mut found: Vec<Asset> = workspace
        .assets
        .values()
        .filter(|asset| scope.allows(workspace, asset))
        .filter(|asset| kind.is_none_or(|kind| asset.kind == kind))
        .filter(|asset| {
            query
                .as_ref()
                .is_none_or(|query| query.matches(workspace, asset))
        })
        .cloned()
        .collect();
    found.sort_by(|left, right| (&left.kind, &left.value).cmp(&(&right.kind, &right.value)));
    let total = found.len();
    found.truncate(SEARCH_LIMIT);
    Ok((found, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        workspace: Workspace,
        company: Id,
        other: Id,
        task: Id,
        assets: Vec<Id>,
    }

    /// five assets: a domain with a port and a title, a bare address, an
    /// endpoint with a technology, an address with no number at all, and one
    /// that belongs to another company.
    fn fixture() -> Fixture {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        let other = workspace.add_company("elsewhere", vec![]);
        let mut task = crate::model::Task::new(
            company,
            "fixture",
            vec![crate::model::ScopeRule::allow("127.0.0.1")],
        );
        task.authorized = true;
        let task = workspace.create_task(task).unwrap();
        let mut asset = Asset::new(company, AssetKind::Subdomain, "app.laboratory.test", None);
        asset.attributes.insert("port".into(), "8443".into());
        asset
            .attributes
            .insert("title".into(), "Laboratory Console".into());
        let with_port = workspace.insert_asset(asset).0;
        let address = workspace
            .insert_asset(Asset::new(company, AssetKind::Ip, "127.0.0.1", None))
            .0;
        let mut endpoint = Asset::new(
            company,
            AssetKind::Endpoint,
            "https://app.laboratory.test/login",
            None,
        );
        endpoint
            .attributes
            .insert("technologies".into(), "React, Nginx".into());
        endpoint
            .attributes
            .insert("status_code".into(), "200".into());
        let endpoint = workspace.insert_asset(endpoint).0;
        // linked to the task through a node of the task.
        let node = workspace
            .insert_node(crate::model::ExplorationNode::new(
                task,
                crate::model::NodeKind::Fact,
                "the endpoint exists",
                "recorded",
            ))
            .unwrap();
        workspace.anchors.insert((node, endpoint));
        let bare = workspace
            .insert_asset(Asset::new(
                company,
                AssetKind::Service,
                "mail.laboratory.test",
                None,
            ))
            .0;
        let foreign = workspace
            .insert_asset(Asset::new(
                other,
                AssetKind::Subdomain,
                "app.elsewhere.test",
                None,
            ))
            .0;
        let assets = vec![with_port, address, endpoint, bare, foreign];
        Fixture {
            workspace,
            company,
            other,
            task,
            assets,
        }
    }

    impl Fixture {
        fn find(&self, expression: &str, kind: Option<AssetKind>) -> Vec<String> {
            let (found, _) = search(
                &self.workspace,
                Scope::Company(self.company),
                expression,
                kind,
            )
            .unwrap_or_else(|error| panic!("{expression}: {error}"));
            found.into_iter().map(|asset| asset.value).collect()
        }

        fn refused(&self, expression: &str) -> QueryError {
            search(
                &self.workspace,
                Scope::Company(self.company),
                expression,
                None,
            )
            .expect_err(expression)
        }
    }

    fn sorted(mut values: Vec<&str>) -> Vec<String> {
        values.sort();
        values.into_iter().map(str::to_owned).collect()
    }

    /// a search returns owned values in a fixed order. tests compare them as
    /// a set, so they are sorted independently of that order.
    fn as_set(values: Vec<String>) -> std::collections::BTreeSet<String> {
        values.into_iter().collect()
    }

    fn ordered(mut values: Vec<String>) -> Vec<String> {
        values.sort();
        values
    }

    #[test]
    fn an_expression_compares_fields_with_each_operator() {
        let f = fixture();
        // containment ignores case, and exact comparison does not.
        assert_eq!(f.find("domain=LABORATORY", None), ["app.laboratory.test"]);
        assert_eq!(
            f.find("domain==app.laboratory.test", None),
            ["app.laboratory.test"]
        );
        assert!(f.find("domain==App.Laboratory.test", None).is_empty());
        // a text attribute.
        assert_eq!(f.find("title=console", None), ["app.laboratory.test"]);
        assert_eq!(
            f.find("page_title==\"Laboratory Console\"", None),
            ["app.laboratory.test"]
        );
        // two words with no operator between them are not an expression.
        assert_eq!(
            f.refused("page_title=Laboratory Console"),
            QueryError::Unexpected("'Console'".into())
        );
        // a whole number, with each comparison.
        assert_eq!(f.find("port>8000", None), ["app.laboratory.test"]);
        assert!(f.find("port>=8444", None).is_empty());
        assert_eq!(f.find("port>=8443", None), ["app.laboratory.test"]);
        assert_eq!(f.find("port<9000", None), ["app.laboratory.test"]);
        assert_eq!(
            f.find("status=200", None),
            ["https://app.laboratory.test/login"]
        );
        assert_eq!(
            f.find("status_code==200", None),
            ["https://app.laboratory.test/login"]
        );
        // the value of an asset by its kind.
        assert_eq!(f.find("ip=127.0", None), ["127.0.0.1"]);
        assert_eq!(
            f.find("url=/login", None),
            ["https://app.laboratory.test/login"]
        );
        assert!(f.find("root_domain=laboratory", None).is_empty());
        // a list attribute, by member and by part of a member.
        assert_eq!(
            f.find("tech==Nginx", None),
            ["https://app.laboratory.test/login"]
        );
        assert_eq!(
            f.find("technology=react", None),
            ["https://app.laboratory.test/login"]
        );
        // an exclusion keeps every asset that has no technologies.
        assert_eq!(f.find("technologies!=Nginx", None).len(), 3);
        // a bare word is looked for in the value and in every attribute.
        assert_eq!(
            as_set(f.find("laboratory", None)),
            as_set(vec![
                "app.laboratory.test".to_owned(),
                "mail.laboratory.test".to_owned(),
                "https://app.laboratory.test/login".to_owned(),
            ])
        );
        assert_eq!(f.find("console", None), ["app.laboratory.test"]);
        assert_eq!(f.find("nginx", None), ["https://app.laboratory.test/login"]);
        // blank text and no filter return every asset of the company.
        assert_eq!(f.find("   ", None).len(), 4);
        assert_eq!(f.find("", Some(AssetKind::Ip)), ["127.0.0.1"]);
        // the kind is a separate filter: it narrows and an expression cannot widen it.
        assert!(f.find("laboratory", Some(AssetKind::Ip)).is_empty());
        assert_eq!(
            f.find("port>1", Some(AssetKind::Endpoint)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn and_binds_tighter_than_or_and_parentheses_group() {
        let f = fixture();
        // read as (ip and port) or endpoint: the address has no port, so only
        // the endpoint is left.
        assert_eq!(
            f.find("ip=127.0.0.1 and port>1 or url=login", None),
            ["https://app.laboratory.test/login"]
        );
        // the same words grouped the other way round.
        assert_eq!(
            ordered(f.find("ip=127.0.0.1 and (port>1 or url=login)", None)),
            Vec::<String>::new()
        );
        assert_eq!(
            f.find("(ip=127.0.0.1 or url=login) and status=200", None),
            ["https://app.laboratory.test/login"]
        );
        // a bare word inside a group, and operators without regard to case.
        assert_eq!(
            ordered(f.find("(console OR nginx) and port>1", None)),
            ["app.laboratory.test"]
        );
        assert_eq!(
            ordered(f.find("console AnD port<9000", None)),
            ["app.laboratory.test"]
        );
        // a word that looks like a field but is not one is searched as text.
        assert_eq!(f.find("hostname=mail", None), Vec::<String>::new());
    }

    /// an exclusion keeps the assets that have no value for the field. a bare
    /// comparison would drop them.
    #[test]
    fn an_exclusion_keeps_the_assets_without_the_field() {
        let f = fixture();
        assert_eq!(
            ordered(f.find("port!=8443", None)),
            sorted(vec![
                "127.0.0.1",
                "https://app.laboratory.test/login",
                "mail.laboratory.test",
            ])
        );
        // every asset is kept: three have no port, and the fourth has another one.
        assert_eq!(f.find("port!=1", None).len(), 4);
        assert_eq!(
            ordered(f.find("title!=console", None)),
            sorted(vec![
                "127.0.0.1",
                "https://app.laboratory.test/login",
                "mail.laboratory.test",
            ])
        );
        assert_eq!(
            ordered(f.find("tech!=Nginx", None)),
            sorted(vec![
                "127.0.0.1",
                "app.laboratory.test",
                "mail.laboratory.test",
            ])
        );
        // a number that is not a number counts as no value.
        let mut workspace = f.workspace.clone();
        workspace
            .assets
            .get_mut(&f.assets[2])
            .unwrap()
            .attributes
            .insert("port".into(), "open".into());
        // the asset with a text in place of a number counts as having no port:
        // an exclusion keeps it and a comparison skips it.
        let (found, _) = search(&workspace, Scope::Company(f.company), "port!=8443", None).unwrap();
        assert_eq!(found.len(), 3);
        let (found, _) = search(&workspace, Scope::Company(f.company), "port>1", None).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value, "app.laboratory.test");
    }

    /// an exclusion on the company or the task removes exactly the assets of
    /// that company or task.
    #[test]
    fn an_exclusion_on_the_company_or_the_task_removes_exactly_those() {
        let f = fixture();
        let everything = |scope: Scope| search(&f.workspace, scope, "", None).unwrap().0.len();
        assert_eq!(everything(Scope::Company(f.company)), 4);
        let other = f.other.to_string();
        let company = f.company.to_string();
        let task = f.task.to_string();
        let elsewhere = search(
            &f.workspace,
            Scope::Company(f.company),
            &format!("company_id!={other}"),
            None,
        )
        .unwrap()
        .0
        .len();
        assert_eq!(elsewhere, 4);
        // naming the company itself leaves nothing.
        assert!(
            search(
                &f.workspace,
                Scope::Company(f.company),
                &format!("company_id={company}"),
                None
            )
            .unwrap()
            .0
            .len()
                == 4
        );
        // the endpoint is the one asset linked to the task.
        let inside = search(
            &f.workspace,
            Scope::Company(f.company),
            &format!("task_id={task}"),
            None,
        )
        .unwrap()
        .0;
        assert_eq!(inside.len(), 1);
        assert_eq!(inside[0].value, "https://app.laboratory.test/login");
        let outside = search(
            &f.workspace,
            Scope::Company(f.company),
            &format!("task_id!={task}"),
            None,
        )
        .unwrap()
        .0
        .len();
        assert_eq!(outside, 3);
    }

    /// a scope is applied to every asset on its own, outside the expression.
    /// an `or` whose first branch matches every asset cannot reach past it.
    #[test]
    fn no_expression_escapes_the_scope() {
        let f = fixture();
        let (found, total) = search(
            &f.workspace,
            Scope::Task(f.task),
            "laboratory or domain=elsewhere",
            None,
        )
        .unwrap();
        assert_eq!(total, 1);
        assert_eq!(found[0].value, "https://app.laboratory.test/login");
        let (found, _) = search(
            &f.workspace,
            Scope::Company(f.company),
            "domain=elsewhere or title=console",
            None,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value, "app.laboratory.test");
        // the other company's assets are reachable only through its own scope.
        let (found, _) = search(
            &f.workspace,
            Scope::Company(f.other),
            "domain=elsewhere",
            None,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_result_is_bounded_and_reports_its_total() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("many", vec![]);
        for index in 0..(SEARCH_LIMIT + 20) {
            workspace.insert_asset(Asset::new(
                company,
                AssetKind::Ip,
                format!("10.0.{index}.1"),
                None,
            ));
        }
        let (found, total) = search(&workspace, Scope::Company(company), "", None).unwrap();
        assert_eq!(found.len(), SEARCH_LIMIT);
        assert_eq!(total, SEARCH_LIMIT + 20);
    }

    #[test]
    fn an_expression_that_breaks_a_rule_is_refused_with_its_reason() {
        let f = fixture();
        assert_eq!(
            f.refused("port=abc"),
            QueryError::NotANumber {
                field: "port",
                value: "abc".into()
            }
        );
        assert_eq!(
            f.refused("status=1.5"),
            QueryError::NotANumber {
                field: "status_code",
                value: "1.5".into()
            }
        );
        assert_eq!(
            f.refused("domain>app"),
            QueryError::UnsupportedOperator {
                field: "domain",
                operator: Operator::Greater
            }
        );
        assert_eq!(
            f.refused("title>=x"),
            QueryError::UnsupportedOperator {
                field: "title",
                operator: Operator::GreaterEqual
            }
        );
        assert_eq!(
            f.refused("tech>1"),
            QueryError::UnsupportedOperator {
                field: "technologies",
                operator: Operator::Greater
            }
        );
        assert_eq!(
            f.refused(&format!("company_id>{}", f.company)),
            QueryError::UnsupportedOperator {
                field: "company_id",
                operator: Operator::Greater
            }
        );
        assert!(matches!(
            f.refused("company_id=not-an-id"),
            QueryError::NotAnId {
                field: "company_id",
                ..
            }
        ));
        // the nil identifier is an identifier: the task is only unknown.
        assert!(parse(&format!("task_id={}", Id::nil())).unwrap().is_some());
        // the expression is incomplete, or a token appears where none may.
        assert_eq!(f.refused("domain=app and"), QueryError::Incomplete);
        assert_eq!(
            f.refused("or domain=app"),
            QueryError::Unexpected("'or'".into())
        );
        assert_eq!(
            f.refused("domain=app domain=mail"),
            QueryError::Unexpected("'domain=mail'".into())
        );
        assert_eq!(f.refused(")"), QueryError::Unexpected("')'".into()));
        assert_eq!(f.refused("(domain=app"), QueryError::MissingClosing);
        assert_eq!(
            f.refused("(domain=app))"),
            QueryError::Unexpected("')'".into())
        );
        // a field with an operator and no value is not a comparison. it is
        // searched as the text it is, as in the reference.
        assert_eq!(f.find("domain=", None), Vec::<String>::new());
        // the bounds.
        assert_eq!(f.refused(&"a".repeat(QUERY_LIMIT + 1)), QueryError::TooLong);
        assert!(parse(&"a".repeat(QUERY_LIMIT)).unwrap().is_some());
        let deep = format!(
            "{}domain=app{}",
            "(".repeat(DEPTH_LIMIT + 1),
            ")".repeat(DEPTH_LIMIT + 1)
        );
        assert_eq!(f.refused(&deep), QueryError::TooDeep);
        let allowed = format!(
            "{}domain=app{}",
            "(".repeat(DEPTH_LIMIT),
            ")".repeat(DEPTH_LIMIT)
        );
        assert!(parse(&allowed).unwrap().is_some());
        // the reason names the rule.
        assert_eq!(
            QueryError::UnsupportedOperator {
                field: "port",
                operator: Operator::Exact
            }
            .to_string(),
            "asset search: port does not support =="
        );
        assert_eq!(
            QueryError::TooDeep.to_string(),
            "asset search: parentheses are nested deeper than 32"
        );
        assert_eq!(
            QueryError::NotAnId {
                field: "task_id",
                value: "x".into()
            }
            .to_string(),
            "asset search: task_id needs an identifier, not \"x\""
        );
    }
}
