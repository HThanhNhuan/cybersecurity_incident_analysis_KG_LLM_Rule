"""Deterministic Predicate Evaluator and Safe Boolean Condition Parser (Phase RULE-4)."""

from enum import Enum
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from backend.rule_execution.execution_models import (
    ConditionASTNode,
    ConditionNodeType,
    ExecutablePredicate,
    PredicateOperator,
)


class ConditionSyntaxError(Exception):
    """Raised when a condition expression contains invalid or unsupported syntax."""
    pass


def evaluate_predicate(predicate: ExecutablePredicate, fields: Dict[str, Any]) -> bool:
    """Evaluate a single detection predicate against normalized record fields.
    
    POLICY:
    - Missing fields evaluate to False.
    - None / null values evaluate to False.
    - Case-insensitive matching is the explicit RULE-4 thesis execution policy for the current Windows-focused supported subset.
    - If expected_value is a list, evaluates to True if ANY item matches (Sigma OR semantics).
    - Safe regex handling with exception suppression.
    """
    actual = fields.get(predicate.field)
    if actual is None:
        return False

    expected = predicate.expected_value
    if expected is None:
        return False

    # If expected value is a collection (list/set/tuple), treat as logical OR
    if isinstance(expected, (list, tuple, set)):
        return any(
            _evaluate_single_comparison(actual, exp_item, predicate.operator, predicate.case_sensitive)
            for exp_item in expected
        )

    return _evaluate_single_comparison(actual, expected, predicate.operator, predicate.case_sensitive)


def _evaluate_single_comparison(
    actual: Any,
    expected: Any,
    operator: PredicateOperator,
    case_sensitive: bool
) -> bool:
    """Evaluate a single scalar comparison."""
    if actual is None or expected is None:
        return False

    # Handle numeric comparisons when operator is EQUALS
    if operator == PredicateOperator.EQUALS:
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            return actual == expected
        try:
            # Check numeric equivalence if one is string representation of int/float
            if str(actual).strip().isdigit() and str(expected).strip().isdigit():
                return int(actual) == int(expected)
        except Exception:
            pass

    actual_str = str(actual)
    expected_str = str(expected)

    if not case_sensitive:
        actual_str_cmp = actual_str.lower()
        expected_str_cmp = expected_str.lower()
    else:
        actual_str_cmp = actual_str
        expected_str_cmp = expected_str

    if operator == PredicateOperator.EQUALS:
        return actual_str_cmp == expected_str_cmp
    elif operator == PredicateOperator.CONTAINS:
        return expected_str_cmp in actual_str_cmp
    elif operator == PredicateOperator.STARTSWITH:
        return actual_str_cmp.startswith(expected_str_cmp)
    elif operator == PredicateOperator.ENDSWITH:
        return actual_str_cmp.endswith(expected_str_cmp)
    elif operator == PredicateOperator.REGEX:
        try:
            flags = 0 if case_sensitive else re.IGNORECASE
            return re.search(expected_str, actual_str, flags=flags) is not None
        except re.error:
            return False

    return False


class _TokenType(str, Enum):
    IDENTIFIER = "IDENTIFIER"
    AND = "AND"
    OR = "OR"
    NOT = "NOT"
    LPAREN = "("
    RPAREN = ")"
    EOF = "EOF"


class _Token:
    def __init__(self, token_type: _TokenType, value: str, position: int) -> None:
        self.type = token_type
        self.value = value
        self.position = position

    def __repr__(self) -> str:
        return f"Token({self.type.value}, '{self.value}')"


def tokenize_condition(condition_str: str) -> List[_Token]:
    """Tokenize a boolean condition expression string."""
    tokens: List[_Token] = []
    i = 0
    n = len(condition_str)

    while i < n:
        c = condition_str[i]
        if c.isspace():
            i += 1
            continue

        if c == '(':
            tokens.append(_Token(_TokenType.LPAREN, '(', i))
            i += 1
        elif c == ')':
            tokens.append(_Token(_TokenType.RPAREN, ')', i))
            i += 1
        else:
            # Read word / identifier
            start = i
            while i < n and not condition_str[i].isspace() and condition_str[i] not in '()':
                i += 1
            val = condition_str[start:i]
            val_lower = val.lower()

            if val_lower == 'and':
                tokens.append(_Token(_TokenType.AND, val, start))
            elif val_lower == 'or':
                tokens.append(_Token(_TokenType.OR, val, start))
            elif val_lower == 'not':
                tokens.append(_Token(_TokenType.NOT, val, start))
            else:
                tokens.append(_Token(_TokenType.IDENTIFIER, val, start))

    tokens.append(_Token(_TokenType.EOF, "", n))
    return tokens


class ConditionParser:
    """Safe recursive descent parser for boolean condition AST."""

    def __init__(self, tokens: List[_Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def current_token(self) -> _Token:
        return self.tokens[self.pos]

    def consume(self, expected_type: _TokenType) -> _Token:
        token = self.current_token()
        if token.type != expected_type:
            raise ConditionSyntaxError(
                f"Expected {expected_type.value} at position {token.position}, found '{token.value}'"
            )
        self.pos += 1
        return token

    def parse(self) -> ConditionASTNode:
        """Parse full expression."""
        ast = self.parse_or()
        if self.current_token().type != _TokenType.EOF:
            tok = self.current_token()
            raise ConditionSyntaxError(f"Unexpected token '{tok.value}' at position {tok.position}")
        return ast

    def parse_or(self) -> ConditionASTNode:
        node = self.parse_and()
        while self.current_token().type == _TokenType.OR:
            self.consume(_TokenType.OR)
            right = self.parse_and()
            node = ConditionASTNode(
                node_type=ConditionNodeType.OR,
                children=[node, right]
            )
        return node

    def parse_and(self) -> ConditionASTNode:
        node = self.parse_not()
        while self.current_token().type == _TokenType.AND:
            self.consume(_TokenType.AND)
            right = self.parse_not()
            node = ConditionASTNode(
                node_type=ConditionNodeType.AND,
                children=[node, right]
            )
        return node

    def parse_not(self) -> ConditionASTNode:
        if self.current_token().type == _TokenType.NOT:
            self.consume(_TokenType.NOT)
            child = self.parse_not()
            return ConditionASTNode(
                node_type=ConditionNodeType.NOT,
                children=[child]
            )
        return self.parse_primary()

    def parse_primary(self) -> ConditionASTNode:
        token = self.current_token()
        if token.type == _TokenType.LPAREN:
            self.consume(_TokenType.LPAREN)
            node = self.parse_or()
            self.consume(_TokenType.RPAREN)
            return node
        elif token.type == _TokenType.IDENTIFIER:
            tok = self.consume(_TokenType.IDENTIFIER)
            return ConditionASTNode(
                node_type=ConditionNodeType.IDENTIFIER,
                identifier=tok.value
            )
        else:
            raise ConditionSyntaxError(
                f"Unexpected token '{token.value}' at position {token.position}"
            )


def parse_condition(condition_raw: str) -> ConditionASTNode:
    """Parse raw condition string into safe ConditionASTNode."""
    if not condition_raw or not condition_raw.strip():
        raise ConditionSyntaxError("Empty condition expression")
    tokens = tokenize_condition(condition_raw)
    parser = ConditionParser(tokens)
    return parser.parse()


def extract_selection_identifiers(node: ConditionASTNode) -> Set[str]:
    """Recursively collect all selection identifiers referenced in the AST."""
    identifiers: Set[str] = set()
    if node.node_type == ConditionNodeType.IDENTIFIER and node.identifier:
        identifiers.add(node.identifier)
    for child in node.children:
        identifiers.update(extract_selection_identifiers(child))
    return identifiers


def evaluate_condition_ast(node: ConditionASTNode, selection_results: Dict[str, bool]) -> bool:
    """Safely and recursively evaluate a ConditionASTNode against selection boolean results.
    
    CRITICAL: Never uses Python eval(). Evaluates purely through recursive AST traversal.
    """
    if node.node_type == ConditionNodeType.IDENTIFIER:
        if not node.identifier:
            return False
        return selection_results.get(node.identifier, False)

    elif node.node_type == ConditionNodeType.NOT:
        if not node.children:
            return False
        return not evaluate_condition_ast(node.children[0], selection_results)

    elif node.node_type == ConditionNodeType.AND:
        if not node.children:
            return False
        return all(evaluate_condition_ast(child, selection_results) for child in node.children)

    elif node.node_type == ConditionNodeType.OR:
        if not node.children:
            return False
        return any(evaluate_condition_ast(child, selection_results) for child in node.children)

    return False

