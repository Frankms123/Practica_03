const mongoose = require('mongoose');

// Schema para Categories
const categorySchema = new mongoose.Schema({
    CategoryID: {
        type: String,
        required: true,
        unique: true,
        trim: true
    },
    CategoryName: {
        type: String,
        required: true,
        trim: true,
        maxlength: 100
    },
    Description: {
        type: String,
        required: false,
        trim: true,
        maxlength: 500
    },
    Image: {
        type: Buffer,  // Para almacenar la imagen como binario
        required: false
    },
    Mime: {
        type: String,  // Para almacenar el tipo MIME (image/jpeg, image/png, etc.)
        required: false,
        trim: true
    }
}, {
    timestamps: true  // Agrega createdAt y updatedAt automáticamente
});

// Método para convertir la imagen a base64 (útil para respuestas JSON)
categorySchema.methods.getImageBase64 = function() {
    if (this.Image && this.Mime) {
        return `data:${this.Mime};base64,${this.Image.toString('base64')}`;
    }
    return null;
};

// Método para obtener el objeto sin el buffer de imagen (para listados)
categorySchema.methods.toJSONWithoutImage = function() {
    const obj = this.toObject();
    delete obj.Image;
    return obj;
};

const Category = mongoose.model('Categories', categorySchema);

module.exports = Category;