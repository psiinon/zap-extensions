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

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.ArrayList;
import java.util.List;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.model.Session;
import org.zaproxy.zap.model.Context;

/** A mocked {@link Session} that keeps its contexts in a list. */
class FakeSession {

    private final Session session =
            mock(Session.class, withSettings().strictness(Strictness.LENIENT));
    private final List<Context> contexts = new ArrayList<>();
    private final List<Context> saved = new ArrayList<>();
    private final List<Context> deleted = new ArrayList<>();
    private int nextId = 1;

    FakeSession() {
        given(session.getContexts()).willAnswer(i -> new ArrayList<>(contexts));
        given(session.getContext(anyString()))
                .willAnswer(
                        i ->
                                contexts.stream()
                                        .filter(c -> c.getName().equals(i.getArgument(0)))
                                        .findFirst()
                                        .orElse(null));
        given(session.getNewContext(anyString())).willAnswer(i -> newContext(i.getArgument(0)));
        willAnswer(i -> saved.add(i.getArgument(0))).given(session).saveContext(any());
        willAnswer(
                        i -> {
                            Context c = i.getArgument(0);
                            contexts.remove(c);
                            return deleted.add(c);
                        })
                .given(session)
                .deleteContext(any());
    }

    Session session() {
        return session;
    }

    Context addContext(String name, String includeRegex) {
        Context context = newContext(name);
        context.addIncludeInContextRegex(includeRegex);
        return context;
    }

    List<Context> contexts() {
        return contexts;
    }

    List<Context> saved() {
        return saved;
    }

    List<Context> deleted() {
        return deleted;
    }

    private Context newContext(String name) {
        Context context = new Context(session, nextId++);
        context.setName(name);
        contexts.add(context);
        return context;
    }
}
