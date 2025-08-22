const express = require('express');
const router = express.Router();
const mongoose = require('mongoose');
const multer = require('multer');
const { authenticateToken, allowGuest, requirePermission } = require('../middleware/auth');

const Category = mongoose.model('Categories');

// Configuración de multer para manejo de archivos en memoria
const storage = multer.memoryStorage();
const upload = multer({
    storage: storage,
    limits: {
        fileSize: 5 * 1024 * 1024 
    },
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed'), false);
        }
    }
});

// GET: Obtener todas las categorías 
router.get('/', async (req, res) => {
    try {
        const categories = await Category.find({}).select('-Image');
        
        const salida = {
            status_code: 200,
            status_message: 'Ok',
            count: categories.length,
            data: categories.length === 0 ? { message: 'No categories found' } : categories
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// GET: Obtener una categoría por CategoryID (Permitir guests)
router.get('/:categoryId', async (req, res) => {
    try {
        const category = await Category.findOne({ CategoryID: req.params.categoryId });
        
        if (!category) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Category not found' }
            });
        }

        const categoryData = category.toObject();
        if (category.Image && category.Mime) {
            categoryData.ImageBase64 = category.getImageBase64();
        }
        delete categoryData.Image;

        const salida = {
            status_code: 200,
            status_message: 'Ok',
            data: categoryData
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// GET: Obtener imagen de una categoría (Permitir guests)
router.get('/:categoryId/image', async (req, res) => {
    try {
        const category = await Category.findOne({ CategoryID: req.params.categoryId });
        
        if (!category || !category.Image) {
            return res.status(404).send('Image not found');
        }

        res.set('Content-Type', category.Mime);
        res.send(category.Image);
    } catch (err) {
        res.status(500).send('Error retrieving image');
    }
});

// POST: Crear nueva categoría (Requiere permiso categories.create - ADMIN+)
router.post('/', authenticateToken, requirePermission('categories.create'), upload.single('image'), async (req, res) => {
    try {
        const { CategoryID, CategoryName, Description } = req.body;

        if (!CategoryID || !CategoryName) {
            return res.status(400).json({
                status_code: 400,
                status_message: 'Bad Request',
                data: { message: 'CategoryID and CategoryName are required' }
            });
        }

        const existingCategory = await Category.findOne({ CategoryID });
        if (existingCategory) {
            return res.status(409).json({
                status_code: 409,
                status_message: 'Conflict',
                data: { message: 'Category with this ID already exists' }
            });
        }

        const newCategory = new Category({
            CategoryID,
            CategoryName,
            Description: Description || ''
        });

        if (req.file) {
            newCategory.Image = req.file.buffer;
            newCategory.Mime = req.file.mimetype;
        }

        await newCategory.save();

        const salida = {
            status_code: 201,
            status_message: 'Created',
            data: {
                message: 'Category created successfully',
                category: newCategory.toJSONWithoutImage()
            }
        };
        
        res.set('Content-Type', 'application/json').status(201).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// PUT: Actualizar categoría (Requiere permiso categories.update - ADMIN+)
router.put('/:categoryId', authenticateToken, requirePermission('categories.update'), upload.single('image'), async (req, res) => {
    try {
        const { CategoryName, Description } = req.body;
        
        const updateData = {};
        if (CategoryName) updateData.CategoryName = CategoryName;
        if (Description !== undefined) updateData.Description = Description;

        if (req.file) {
            updateData.Image = req.file.buffer;
            updateData.Mime = req.file.mimetype;
        }

        const updatedCategory = await Category.findOneAndUpdate(
            { CategoryID: req.params.categoryId },
            updateData,
            { new: true, runValidators: true }
        );

        if (!updatedCategory) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Category not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Updated',
            data: {
                message: 'Category updated successfully',
                category: updatedCategory.toJSONWithoutImage()
            }
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

// DELETE: Eliminar categoría (Requiere permiso categories.delete - ADMIN+)
router.delete('/:categoryId', authenticateToken, requirePermission('categories.delete'), async (req, res) => {
    try {
        const deletedCategory = await Category.findOneAndDelete({ CategoryID: req.params.categoryId });

        if (!deletedCategory) {
            return res.status(404).json({
                status_code: 404,
                status_message: 'Not Found',
                data: { message: 'Category not found' }
            });
        }

        const salida = {
            status_code: 200,
            status_message: 'Deleted',
            data: { message: `Category "${deletedCategory.CategoryName}" deleted successfully` }
        };
        
        res.set('Content-Type', 'application/json').status(200).send(salida);
    } catch (err) {
        const salida = {
            status_code: 500,
            status_message: 'Internal Server Error',
            data: { message: err.message }
        };
        res.set('Content-Type', 'application/json').status(500).send(salida);
    }
});

module.exports = router;