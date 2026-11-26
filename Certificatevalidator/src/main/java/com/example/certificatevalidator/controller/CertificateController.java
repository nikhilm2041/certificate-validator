
package com.example.certificatevalidator.controller;

import com.example.certificatevalidator.model.ValidationResult;
import com.example.certificatevalidator.service.PdfValidationService;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

@Controller
public class CertificateController {

    private final PdfValidationService pdfValidationService;

    public CertificateController(
            PdfValidationService pdfValidationService) {
        this.pdfValidationService = pdfValidationService;
    }

    @GetMapping("/")
    public String home() {
        return "index";
    }

    @PostMapping("/validate")
    public String validatePdf(
            @RequestParam("file") MultipartFile file,
            Model model) {

        if (file == null || file.isEmpty()) {
            model.addAttribute(
                    "error",
                    "Please select a PDF file."
            );
            return "index";
        }

        String filename = file.getOriginalFilename();

        if (filename == null
                || !filename.toLowerCase().endsWith(".pdf")) {

            model.addAttribute(
                    "error",
                    "Please upload a PDF file."
            );
            return "index";
        }

        if (file.getSize() > 25L * 1024 * 1024) {
            model.addAttribute(
                    "error",
                    "File size must not exceed 25 MB."
            );
            return "index";
        }

        try {
            ValidationResult result =
                    pdfValidationService.validatePdf(file);

            model.addAttribute("result", result);
            model.addAttribute("fileName", filename);

            return "result";

        } catch (Exception e) {
            model.addAttribute(
                    "error",
                    "PDF validation failed: " + e.getMessage()
            );

            return "index";
        }
    }
}
