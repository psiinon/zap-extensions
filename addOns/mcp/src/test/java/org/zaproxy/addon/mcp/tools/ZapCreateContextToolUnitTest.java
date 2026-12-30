/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.mcp.tools;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.model.Model;
import org.zaproxy.addon.mcp.ExtensionMcp;
import org.zaproxy.addon.mcp.McpTool.ToolArguments;
import org.zaproxy.addon.mcp.McpToolException;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.testutils.TestUtils;

/** Unit tests for {@link ZapCreateContextTool}. */
class ZapCreateContextToolUnitTest extends TestUtils {

    private FakeSession fakeSession;
    private ZapCreateContextTool tool;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionMcp());
        fakeSession = new FakeSession();
        Model model = mock(Model.class, withSettings().strictness(Strictness.LENIENT));
        given(model.getSession()).willReturn(fakeSession.session());
        Model.setSingletonForTesting(model);
        tool = new ZapCreateContextTool();
    }

    @Test
    void shouldCreateContextWithEscapedUrlAndExtraRegexes() throws Exception {
        // When
        tool.execute(
                args(
                        Map.of("name", "ctx", "url", "https://example.com/a?b"),
                        Map.of(
                                "include_regexes", List.of("https://api.example.com.*"),
                                "exclude_regexes", List.of(".*logout.*"))));

        // Then
        Context context = fakeSession.contexts().get(0);
        assertThat(context.getName(), is(equalTo("ctx")));
        assertThat(
                context.getIncludeInContextRegexs(),
                contains("https://example\\.com/a\\?b.*", "https://api.example.com.*"));
        assertThat(context.getExcludeFromContextRegexs(), contains(".*logout.*"));
    }

    @Test
    void shouldFailIfContextExistsAndNotReplacing() {
        // Given
        Context existing = fakeSession.addContext("ctx", "https://user.example.com.*");

        // When
        McpToolException e =
                assertThrows(
                        McpToolException.class,
                        () ->
                                tool.execute(
                                        args(
                                                Map.of("name", "ctx", "url", "https://x.com"),
                                                Map.of())));

        // Then
        assertThat(e.getMessage(), containsString("ctx"));
        assertThat(fakeSession.contexts(), contains(existing));
        assertThat(fakeSession.deleted(), hasSize(0));
    }

    @Test
    void shouldReplaceExistingContextWhenAsked() throws Exception {
        // Given
        Context existing = fakeSession.addContext("ctx", "https://user.example.com.*");

        // When
        tool.execute(
                args(Map.of("name", "ctx", "url", "https://x.com", "replace", "true"), Map.of()));

        // Then
        assertThat(fakeSession.deleted(), contains(existing));
        assertThat(fakeSession.contexts(), hasSize(1));
        Context context = fakeSession.contexts().get(0);
        assertThat(context, is(not(sameInstance(existing))));
        assertThat(context.getIncludeInContextRegexs(), contains("https://x\\.com.*"));
    }

    @Test
    void shouldReportInvalidRegexBeforeChangingAnything() {
        // Given
        Context existing = fakeSession.addContext("ctx", "https://user.example.com.*");

        // When
        McpToolException e =
                assertThrows(
                        McpToolException.class,
                        () ->
                                tool.execute(
                                        args(
                                                Map.of(
                                                        "name",
                                                        "ctx",
                                                        "url",
                                                        "https://x.com",
                                                        "replace",
                                                        "true"),
                                                Map.of("include_regexes", List.of("(unclosed")))));

        // Then
        assertThat(e.getMessage(), containsString("include_regexes"));
        assertThat(e.getMessage(), containsString("(unclosed"));
        assertThat(fakeSession.contexts(), contains(existing));
        assertThat(fakeSession.deleted(), hasSize(0));
    }

    private static ToolArguments args(
            Map<String, String> strings, Map<String, List<String>> lists) {
        return new ToolArguments(strings, lists);
    }
}
