"""Cases for `asvsbgraphql.server-hardening` (run for the `limits` check)."""

from __future__ import annotations

from . import Case

APOLLO = "import { ApolloServer } from '@apollo/server';\n"
YOGA = "import { createYoga } from 'graphql-yoga';\n"
GRAPHENE = "import graphene\nfrom flask_graphql import GraphQLView\n\n"

LIMITS = Case(
    violating=(
        (
            {"server.js": APOLLO + "const server = new ApolloServer({ typeDefs, resolvers });\n"},
            "no source names a depth",
        ),
        (
            {"server.ts": YOGA + "const yoga = createYoga({ schema });\n"},
            "no source names a depth",
        ),
        (
            {
                "app.py": GRAPHENE
                + "class Query(graphene.ObjectType):\n    hello = graphene.String()\n"
            },
            "no source names a depth",
        ),
        (
            {
                "app.py": "import strawberry\n\n@strawberry.type\nclass Query:\n    x: int = 1\n",
                "readme.js": "// depthLimit would go here\n",
            },
            "no source names a depth",
        ),
    ),
    clean=(
        {
            "server.js": APOLLO
            + "import depthLimit from 'graphql-depth-limit';\n"
            + "new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(7)] });\n"
        },
        {
            "server.ts": YOGA
            + "import { useGraphQLArmor } from '@escape.tech/graphql-armor';\n"
            + "createYoga({ schema, plugins: [useGraphQLArmor()] });\n"
        },
        {
            "app.py": "import strawberry\nfrom strawberry.extensions import QueryDepthLimiter\n\n"
            "schema = strawberry.Schema(query=Query, extensions=[QueryDepthLimiter(max_depth=8)])\n"
        },
        {
            "app.py": GRAPHENE
            + "from graphene_validator import depth_limit_validator\n"
            + "rules = [depth_limit_validator(max_depth=10)]\n"
        },
    ),
    unsupported={
        "main.go": 'package main\n\nimport "github.com/graphql-go/graphql"\n\nfunc main() {}\n'
    },
    masked=(
        (
            {
                "server.js": APOLLO
                + "// validationRules: [depthLimit(7)]\n"
                + "const note = 'use queryComplexity';\n"
                + "new ApolloServer({ typeDefs, resolvers });\n"
            },
            "finding",
        ),
    ),
    args={"check": "limits"},
)

CASES = {"asvsbgraphql.server-hardening": LIMITS}
