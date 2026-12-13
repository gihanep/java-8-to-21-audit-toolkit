package com.example.legacy;

import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;
import javax.servlet.http.HttpServletRequest;
import javax.validation.Valid;
import javax.validation.constraints.NotNull;
import javax.jms.Message;
import javax.mail.internet.MimeMessage;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class OrderController {

    @PersistenceContext
    private EntityManager entityManager;

    public String find(@Valid @NotNull String id, HttpServletRequest request) {
        return request.getParameter(id);
    }

    public void onMessage(Message message, MimeMessage mail) {
        // integration placeholders
    }

    // Legacy checksum used for a partner signature
    public byte[] signature(byte[] body) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5").digest(body);
    }
}
