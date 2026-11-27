
const express = require('express');
const router = express.Router();

const multer = require('multer');
const path = require('path');
const fs = require('fs');

const db = require('../db');

// Krijimi i folderit për fotografi dhe video
const uploadDir = path.join(
    __dirname,
    '../uploads/listings'
);

if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

// Konfigurimi i Multer
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },

    filename: (req, file, cb) => {
        const extension = path.extname(file.originalname);

        const filename =
            Date.now() + '-' +
            Math.round(Math.random() * 1e9) +
            extension;

        cb(null, filename);
    }
});

const upload = multer({
    storage,

    limits: {
        fileSize: 50 * 1024 * 1024,
        files: 10
    },

    fileFilter: (req, file, cb) => {
        const allowed =
            file.mimetype.startsWith('image/') ||
            file.mimetype.startsWith('video/');

        if (allowed) {
            cb(null, true);
        } else {
            cb(new Error('Only images and videos are allowed.'));
        }
    }
});

// Middleware JWT
// Përdor middleware-in ekzistues të autentikimit
const verifyToken = require('../middleware/authMiddleware');

// CREATE LISTING
router.post(
    '/',
    verifyToken,
    upload.array('media', 10),
    async (req, res) => {

        try {
            const {
                firstName,
                lastName,
                phone,
                email,
                country,
                governorate,
                city,
                address,
                title,
                category,
                description,
                price,
                currency
            } = req.body;

            // Kontrollimi i të dhënave
            if (
                !firstName ||
                !lastName ||
                !phone ||
                !email ||
                !governorate ||
                !address ||
                !title ||
                !category ||
                !description ||
                price === undefined ||
                price === '' ||
                !Number.isFinite(Number(price)) ||
                Number(price) < 0
            ) {
                return res.status(400).json({
                    message: 'Please complete all required fields.'
                });
            }

            if (!req.files || req.files.length === 0) {
                return res.status(400).json({
                    message: 'At least one image or video is required.'
                });
            }

            // ID merret nga JWT, jo nga frontend
            const userId = req.user.id;

            // Ruajtja e shpalljes
            const [result] = await db.execute(
                `INSERT INTO listings (
                    user_id,
                    first_name,
                    last_name,
                    phone,
                    email,
                    country,
                    governorate,
                    city,
                    address,
                    title,
                    category,
                    description,
                    price,
                    currency
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                [
                    userId,
                    firstName,
                    lastName,
                    phone,
                    email,
                    country || 'Egypt',
                    governorate,
                    city || null,
                    address,
                    title,
                    category,
                    description,
                    Number(price),
                    currency || 'EGP'
                ]
            );

            const listingId = result.insertId;

            // Ruajtja e fotove dhe videove
            for (const file of req.files) {

                const filePath =
                    `/uploads/listings/${file.filename}`;

                const fileType =
                    file.mimetype.startsWith('image/')
                        ? 'image'
                        : 'video';

                await db.execute(
                    `INSERT INTO listing_media (
                        listing_id,
                        file_path,
                        file_type,
                        original_name
                    ) VALUES (?, ?, ?, ?)`,
                    [
                        listingId,
                        filePath,
                        fileType,
                        file.originalname
                    ]
                );
            }

            return res.status(201).json({
                success: true,
                message: 'Listing created successfully!',
                listingId
            });

        } catch (error) {

            console.error('Create listing error:', error);

            // Fshirja e fajllave nëse ruajtja dështon
            if (req.files) {
                req.files.forEach(file => {
                    if (fs.existsSync(file.path)) {
                        fs.unlinkSync(file.path);
                    }
                });
            }

            return res.status(500).json({
                message: 'Failed to create listing.'
            });
        }
    }
);

module.exports = router;
