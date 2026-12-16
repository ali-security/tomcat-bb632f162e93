/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.session;

import java.io.File;
import java.io.IOException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;

/*
 * The session ID used to look up a persisted session is provided by the client
 * (e.g. via the JSESSIONID cookie). The FileStore must never read, write or
 * delete a file outside of its configured storage directory, whatever the
 * session ID is (CVE-2020-9484).
 */
public class TestFileStore extends LoggingBaseTest {

    private File baseDir;
    private File storeDir;
    private PersistentManager manager;
    private FileStore store;


    @Override
    @Before
    public void setUp() throws Exception {
        super.setUp();

        baseDir = new File(getTemporaryDirectory(), "filestore");
        storeDir = new File(baseDir, "store");

        manager = new PersistentManager();
        manager.setContext(new TesterContext());

        store = new FileStore();
        store.setDirectory(storeDir.getAbsolutePath());
        manager.setStore(store);
    }


    @Test
    public void testSaveLoadRemoveInsideStorageDirectory() throws Exception {
        store.save(createSession("valid"));
        File file = new File(storeDir, "valid.session");
        Assert.assertTrue(file.isFile());

        Session loaded = store.load("valid");
        Assert.assertNotNull(loaded);
        Assert.assertEquals("valid", loaded.getIdInternal());

        store.remove("valid");
        Assert.assertFalse(file.exists());
    }


    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        // A file the attacker was able to place in a known location outside
        // of the session storage directory
        File uploadDir = new File(baseDir, "upload");
        writeSessionFile(uploadDir, "evil");
        Assert.assertTrue(new File(uploadDir, "evil.session").isFile());

        // Session ID with a path traversal, e.g. JSESSIONID=../upload/evil
        Assert.assertNull(store.load("../upload/evil"));
    }


    @Test
    public void testSaveOutsideStorageDirectory() throws Exception {
        store.save(createSession("../outside"));
        Assert.assertFalse(new File(baseDir, "outside.session").exists());
    }


    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        Assert.assertTrue(baseDir.mkdirs() || baseDir.isDirectory());
        File victim = new File(baseDir, "victim.session");
        Assert.assertTrue(victim.createNewFile());

        store.remove("../victim");
        Assert.assertTrue(victim.exists());
    }


    /*
     * CVE-2021-25329. A sibling directory whose name starts with the name of
     * the storage directory (e.g. "store-evil" next to "store") must not be
     * treated as being inside the storage directory.
     */
    @Test
    public void testLoadSiblingDirectoryWithSamePrefix() throws Exception {
        File siblingDir = new File(baseDir, "store-evil");
        writeSessionFile(siblingDir, "evil");
        Assert.assertTrue(new File(siblingDir, "evil.session").isFile());

        Assert.assertNull(store.load("../store-evil/evil"));
    }


    @Test
    public void testSaveSiblingDirectoryWithSamePrefix() throws Exception {
        File siblingDir = new File(baseDir, "store-evil");
        Assert.assertTrue(siblingDir.mkdirs() || siblingDir.isDirectory());

        store.save(createSession("../store-evil/outside"));
        Assert.assertFalse(new File(siblingDir, "outside.session").exists());
    }


    private StandardSession createSession(String id) {
        StandardSession session = new StandardSession(manager);
        session.setValid(true);
        session.setId(id, false);
        return session;
    }


    private void writeSessionFile(File dir, String id) throws IOException {
        FileStore otherStore = new FileStore();
        otherStore.setDirectory(dir.getAbsolutePath());
        otherStore.setManager(manager);
        otherStore.save(createSession(id));
    }
}
